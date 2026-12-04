package devicepolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
)

const javaMavenOwnershipKey = "maven"

// JavaPolicy is the compiled package_config/java policy delivered to this
// device. Maven is its only client.
type JavaPolicy struct {
	Ecosystem   string   `json:"ecosystem"`
	Clients     []string `json:"clients"`
	RegistryURL string   `json:"registry_url"`
	Auth        struct {
		Scheme string `json:"scheme"`
		APIKey string `json:"api_key"`
	} `json:"auth"`

	deviceID string
}

// JavaObserved is the strict, secret-free package_config/java report body.
// Field order is the wire order.
type JavaObserved struct {
	Ecosystem string `json:"ecosystem"`
	Clients   struct {
		Maven MavenObserved `json:"maven"`
	} `json:"clients"`
}

// ParseJavaPolicy strictly validates one compiled package_config/java policy.
func ParseJavaPolicy(raw json.RawMessage, deviceID string) (JavaPolicy, error) {
	var policy JavaPolicy
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return JavaPolicy{}, errors.New("java: policy is not a well-formed policy object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return JavaPolicy{}, errors.New("java: policy has trailing data")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return JavaPolicy{}, errors.New("java: policy contains duplicate JSON keys")
	}
	// encoding/json matches field names in any letter case; the compiled
	// policy spells them exactly.
	top, ok := javaExactKeys(raw, "ecosystem", "clients", "registry_url", "auth")
	if ok {
		_, ok = javaExactKeys(top["auth"], "scheme", "api_key")
	}
	if !ok {
		return JavaPolicy{}, errors.New("java: policy field names are not the compiled ones")
	}
	switch {
	case policy.Ecosystem != "java":
		return JavaPolicy{}, errors.New("java: policy ecosystem is not java")
	case !slices.Equal(policy.Clients, []string{"maven"}):
		return JavaPolicy{}, errors.New("java: policy clients must be exactly maven")
	case policy.Auth.Scheme != pypiAuthScheme:
		return JavaPolicy{}, errors.New("java: unsupported auth scheme")
	case strings.Contains(policy.Auth.APIKey, "::"):
		return JavaPolicy{}, errors.New("java: policy api_key already contains a source suffix")
	}
	// isNPMSafe also keeps the credential free of XML markup and of the ${
	// Maven would interpolate.
	for _, part := range []struct {
		name, value string
		max         int
	}{{"api_key", policy.Auth.APIKey, npmrcMaxKeyBytes}, {"device_id", deviceID, npmrcMaxSerialBytes}} {
		if part.value == "" || len(part.value) > part.max || !isNPMSafe(part.value) {
			return JavaPolicy{}, fmt.Errorf("java: policy %s is empty, too long, or has unsupported characters", part.name)
		}
	}
	u, err := parsePyPIRegistryURL(policy.RegistryURL)
	if err != nil {
		return JavaPolicy{}, fmt.Errorf("java: policy %w", err)
	}
	if u.EscapedPath() != "/java" {
		return JavaPolicy{}, errors.New("java: policy registry_url path must be /java")
	}
	policy.deviceID = deviceID
	return policy, nil
}

func javaExactKeys(raw json.RawMessage, names ...string) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, false
	}
	for name := range fields {
		if !slices.Contains(names, name) {
			return nil, false
		}
	}
	return fields, true
}

// DeviceToken is the Maven server password: the tenant key bound to this
// device.
func (p JavaPolicy) DeviceToken() string { return p.Auth.APIKey + "::dev:" + p.deviceID }

// JavaCoordinator fetches one package_config/java policy and enforces its Maven
// client in the target user's ~/.m2/settings.xml.
type JavaCoordinator struct {
	Fetcher    Fetcher
	Reporter   Reporter
	Exec       executor.Executor
	CustomerID string
	DeviceID   string
	Platform   string
	Logf       func(format string, args ...any)
	Warnf      func(format string, args ...any)

	writeState func(category, target string, state AppliedTargetState) error
}

type javaFixedFetcher struct{ policy EffectivePolicy }

func (f javaFixedFetcher) Fetch(_ context.Context, _, _, category, target string) (EffectivePolicy, error) {
	if category != CategoryPackageConfig || target != TargetJava {
		return EffectivePolicy{}, errors.New("devicepolicy: fixed Java fetch identity mismatch")
	}
	return f.policy, nil
}

// Reconcile runs one fetch-once package_config/java cycle.
func (c *JavaCoordinator) Reconcile(ctx context.Context) error {
	if c.Fetcher == nil {
		return errors.New("devicepolicy: nil Java fetcher")
	}
	effective, err := c.Fetcher.Fetch(ctx, c.CustomerID, c.DeviceID, CategoryPackageConfig, TargetJava)
	if err != nil {
		return fmt.Errorf("devicepolicy: fetch Java policy: %w", err)
	}
	if !effective.present() {
		c.logf("devicepolicy: run-config carried no package_config/java policy; leaving state untouched")
		return nil
	}
	if effective.Clear {
		return c.clear(ctx, effective)
	}
	effective.Enforcement = canonicalEnforcement(effective.Enforcement)
	policy, err := ParseJavaPolicy(effective.Policy, c.DeviceID)
	if err != nil {
		return errors.Join(err, c.report(ctx, effective, StatePolicyNotApplied, nil))
	}
	writer, closeHome, err := c.openWriter(policy.RegistryURL, policy.DeviceToken())
	if err != nil {
		state := StateWriteFailed
		if errors.Is(err, ErrNoTargetUser) || errors.Is(err, secureuserfile.ErrNoTargetUser) {
			state = StatePolicyNotApplied
		}
		return errors.Join(err, c.report(ctx, effective, state, nil))
	}
	defer closeHome()
	return c.enforce(ctx, effective, writer)
}

// enforce routes on one lock-free read: a file that cannot be read or parsed,
// a pair the MDM channel owns, and a conflicting file are only observed. Only a
// clean file in the DMG channel is edited, under the settings lock.
func (c *JavaCoordinator) enforce(ctx context.Context, effective EffectivePolicy, writer *MavenSettingsWriter) error {
	v, err := writer.view()
	if err != nil || (v.existed && v.layout == nil) {
		if err == nil {
			err = mavenRefusal(v.refusal)
		}
		return errors.Join(err, c.report(ctx, effective, StateVerificationFailed, &mavenUnreadable))
	}
	lane := configaudit.MavenLaneDMG
	if effective.Enforcement == enforcementMDM {
		lane = configaudit.MavenLaneMDM
	} else if v.layout != nil {
		if _, _, mdm := v.layout.Lane(configaudit.MavenLaneMDM); mdm {
			lane = configaudit.MavenLaneMDM
		}
	}
	observed := writer.observe(v, lane)
	if lane == configaudit.MavenLaneMDM {
		state := StatePolicyNotApplied
		switch {
		case observed.ConfigStatus == authTokenUnreadable:
			state = StateVerificationFailed
		case mavenPairIntact(v.layout, lane, writer.want.url):
			// The statuses carry drift in the pair's fields or the file's
			// protection; the pair is still MDM's.
			state = StateMDMManaged
		}
		return c.report(ctx, effective, state, &observed)
	}
	if v.layout != nil && mavenConflict(v.layout, lane, writer.want.url) != "" {
		return c.report(ctx, effective, StatePolicyNotApplied, &observed)
	}

	release, err := writer.lock()
	if err != nil {
		return errors.Join(err, c.report(ctx, effective, StateWriteFailed, &observed))
	}
	collector := &collectingReporter{}
	childErr := c.childReconciler(effective, writer, collector).Reconcile(ctx)
	state := StateVerificationFailed
	if len(collector.reports) == 1 {
		state = collector.reports[0].State
	} else {
		childErr = errors.Join(childErr, fmt.Errorf("devicepolicy: Maven child produced %d reports", len(collector.reports)))
	}
	if v, err = writer.view(); err != nil {
		observed = mavenUnreadable
	} else {
		observed = writer.observe(v, lane)
	}
	observedState := StatePolicyNotApplied
	switch {
	case observed == mavenAllMatch:
		observedState = StateCompliant
	case observed.ConfigStatus == authTokenUnreadable:
		observedState = StateVerificationFailed
	}
	state = aggregateGoState([]goComponentResult{{state: state}, {state: observedState}})
	// A rotated-out token must not linger in a backup once the new one is in
	// place.
	if goComponentSucceeded(state) {
		if err := writer.file.PurgeBackups(); err != nil {
			c.warnf("devicepolicy: could not remove Maven settings backups; retrying next run: %v", err)
		}
	}
	release()
	return errors.Join(childErr, err, c.report(ctx, effective, state, &observed))
}

// clear removes the DMG pair without a report. It takes the settings lock only
// when there is something to remove, so clearing an untouched home creates
// nothing.
func (c *JavaCoordinator) clear(ctx context.Context, effective EffectivePolicy) error {
	writer, closeHome, err := c.openWriter("", "")
	if err != nil {
		return fmt.Errorf("devicepolicy: Java clear requires an enforceable target user: %w", err)
	}
	defer closeHome()
	needed, err := writer.clearNeeded()
	if err != nil {
		return fmt.Errorf("devicepolicy: inspect Maven settings before clear: %w", err)
	}
	if needed {
		release, err := writer.lock()
		if err != nil {
			return err
		}
		defer release()
	}
	effective.Enforcement = enforcementDMG
	return c.childReconciler(effective, writer, &collectingReporter{}).Reconcile(ctx)
}

func (c *JavaCoordinator) openWriter(registryURL, password string) (*MavenSettingsWriter, func(), error) {
	if c.Exec == nil {
		return nil, nil, errors.New("devicepolicy: nil Java executor")
	}
	home, err := secureuserfile.OpenUserHome(c.Exec)
	if err != nil {
		return nil, nil, err
	}
	writer, err := newMavenSettingsWriter(home, registryURL, password)
	if err != nil {
		_ = home.Close()
		return nil, nil, err
	}
	return writer, func() { _ = home.Close() }, nil
}

func (c *JavaCoordinator) childReconciler(effective EffectivePolicy, writer *MavenSettingsWriter, reporter Reporter) *Reconciler {
	return &Reconciler{
		Fetcher:             javaFixedFetcher{policy: effective},
		Reporter:            reporter,
		Writer:              writer,
		CustomerID:          c.CustomerID,
		DeviceID:            c.DeviceID,
		Platform:            c.Platform,
		Category:            CategoryPackageConfig,
		Target:              TargetJava,
		OwnershipTarget:     JavaMavenOwnershipTarget,
		OwnershipStateValue: JavaMavenOwnershipValue,
		OwnershipKey:        javaMavenOwnershipKey,
		OwnsByMarker:        true,
		Converged:           writer.Converged,
		FullStateDrift:      true,
		RestoreSnapshot:     writer.RestoreSnapshot,
		ProbeExpected:       func(string) (bool, string) { return false, "" },
		ProbeContent:        func(string) (bool, map[string]json.RawMessage, error) { return true, nil, nil },
		Render:              func(json.RawMessage) (string, error) { return JavaMavenOwnershipValue, nil },
		Logf:                c.Logf,
		Warnf:               c.Warnf,
		writeState:          c.writeState,
		probeState:          ProbeAppliedStateWritable,
	}
}

// report sends the one compliance report of a non-clear cycle. applied_hash is
// set only when the policy is in place.
func (c *JavaCoordinator) report(ctx context.Context, effective EffectivePolicy, state string, maven *MavenObserved) error {
	var observed json.RawMessage
	if maven != nil {
		body := JavaObserved{Ecosystem: "java"}
		body.Clients.Maven = *maven
		observed, _ = json.Marshal(body) // strings only; cannot fail
	}
	applied := ""
	if goComponentSucceeded(state) {
		applied = effective.Hash
	}
	report := ComplianceReport{
		Category: CategoryPackageConfig, Target: TargetJava, State: state, AppliedHash: applied,
		EvaluatedHash: effective.Hash, AgentVersion: AgentVersion(), Platform: c.Platform,
		Observed: observed, EvaluatedEnforcement: effective.Enforcement,
	}
	c.logf("devicepolicy: reporting aggregate state=%s category=%s target=%s", state, CategoryPackageConfig, TargetJava)
	if c.Reporter == nil {
		return nil
	}
	if err := c.Reporter.Report(ctx, c.CustomerID, c.DeviceID, report); err != nil {
		return fmt.Errorf("devicepolicy: report Java state %s: %w", state, err)
	}
	return nil
}

func (c *JavaCoordinator) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func (c *JavaCoordinator) warnf(format string, args ...any) {
	if c.Warnf != nil {
		c.Warnf(format, args...)
	}
}
