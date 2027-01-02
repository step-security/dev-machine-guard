package devicepolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"

	"github.com/step-security/dev-machine-guard/internal/aiagents/configedit"
	"github.com/step-security/dev-machine-guard/internal/aiagents/redact"
	"github.com/step-security/dev-machine-guard/internal/detector"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

// Compliance reasons. When several apply, the first in aiReasonOrder is sent.
const (
	aiReasonVerified          = "verified"
	aiReasonUnmatched         = "unmatched_rule"
	aiReasonUnsupportedClient = "unsupported_client"
	aiReasonUnsupportedSource = "unsupported_source"
	aiReasonUncoveredSource   = "uncovered_source"
	aiReasonManagedConflict   = "managed_conflict"
	aiReasonRemoved           = "removed"
	aiReasonAmbiguousName     = "ambiguous_name"
	aiReasonUntrustedHook     = "untrusted_hook"
	aiReasonReloadUnverified  = "reload_unverified"
	aiReasonInvalidPolicy     = "invalid_policy"
	aiReasonWriteFailed       = "write_failed"
	aiReasonDrift             = "drift"
)

var aiReasonOrder = []string{
	aiReasonWriteFailed, aiReasonUncoveredSource, aiReasonManagedConflict, aiReasonUnsupportedClient,
	aiReasonUntrustedHook, aiReasonAmbiguousName, aiReasonUnsupportedSource, aiReasonDrift, aiReasonReloadUnverified,
}

var aiReasonState = map[string]string{
	aiReasonVerified:          StateCompliant,
	aiReasonUnmatched:         StateCompliant,
	aiReasonUnsupportedClient: StatePolicyNotApplied,
	aiReasonUnsupportedSource: StatePolicyNotApplied,
	aiReasonUncoveredSource:   StatePolicyNotApplied,
	aiReasonManagedConflict:   StatePolicyNotApplied,
	aiReasonRemoved:           StatePolicyNotApplied,
	aiClearConsentRevoked:     StatePolicyNotApplied,
	aiReasonAmbiguousName:     StateVerificationFailed,
	aiReasonUntrustedHook:     StateVerificationFailed,
	aiReasonReloadUnverified:  StateVerificationFailed,
	aiReasonInvalidPolicy:     StateVerificationFailed,
	aiReasonWriteFailed:       StateWriteFailed,
	aiReasonDrift:             StateDriftDetected,
}

// aiClientFloor is the first version of each client whose controls were
// verified together.
var aiClientFloor = map[string]string{model.AgentClaudeCode: "2.1.341", model.AgentCodex: "0.180.0"}

// AIAgentReconciler converges one AI coding client of the current user to the
// assigned policy for that user. It runs only as that user, never elevated.
type AIAgentReconciler struct {
	Exec       executor.Executor
	Skipper    *tcc.Skipper
	Fetcher    Fetcher
	Reporter   Reporter
	CustomerID string
	DeviceID   string
	UserToken  string
	Platform   string
	Target     string
	Executable string // absolute path the client's hook runs
	Logf       func(format string, args ...any)
	Warnf      func(format string, args ...any)

	home     *secureuserfile.Home
	dir      string // the client's configuration folder
	dirErr   error  // why it is missing or must not be touched
	account  string
	state    *aiAgentState
	handlers policyHandlers
	// stateErr is set when the stored record or its folder must not be used
	// for any change. The record is kept as it is.
	stateErr error
	reasons  map[string]bool
}

func (r *AIAgentReconciler) warnf(format string, args ...any) {
	if r.Warnf != nil {
		r.Warnf("ai-agent policy: target=%s %s", r.Target, redact.String(fmt.Sprintf(format, args...)))
	}
}

func (r *AIAgentReconciler) fail(reason string, err error) {
	r.reasons[reason] = true
	if err != nil && r.Logf != nil {
		r.Logf("ai-agent policy: target=%s %s: %s", r.Target, reason, redact.String(err.Error()))
	}
}

// open resolves the user, the client's folder and the stored record.
func (r *AIAgentReconciler) open() (err error) {
	if r.home, err = secureuserfile.OpenUserHome(r.Exec); err != nil {
		return err
	}
	r.Exec = executor.NewUserAwareExecutor(r.Exec, r.home.Username())
	if err = executor.UserEnvironmentError(r.Exec); err == nil {
		r.account, err = currentAccountID()
	}
	if err == nil {
		if _, id, _ := strings.Cut(r.account, ":"); id != r.home.User().Uid {
			err = errors.New("user_context_required: not running as the signed-in user")
		}
	}
	if err == nil {
		r.state, err = readAIAgentState(r.account, r.Target)
	}
	if err != nil {
		_ = r.home.Close()
		return err
	}
	if _, r.stateErr = aiStateFolder(); r.stateErr == nil {
		r.stateErr = r.state.check(r.Target)
	}
	r.dir = detector.AgentConfigDir(r.Exec, r.home.Path(), AIClient(r.Target))
	_, r.dirErr = r.Exec.GuardedFiles([]string{r.home.Path(), r.dir}, func(p string) string {
		if r.Skipper.WithinProtected(p) {
			return "tcc_protected"
		}
		return ""
	}, 0).Stat(r.dir)
	r.reasons = map[string]bool{}
	return nil
}

// absent reports that the client has no configuration folder yet.
func (r *AIAgentReconciler) absent() bool { return errors.Is(r.dirErr, os.ErrNotExist) }

// openFile opens a client settings file, unless reading it could raise a macOS
// privacy prompt.
func (r *AIAgentReconciler) openFile(path string) (*clientFile, error) {
	if r.Skipper.WithinProtected(path) || filepath.Dir(path) == r.dir && r.dirErr != nil && !r.absent() {
		return nil, errors.New("devicepolicy: the client's configuration folder is protected or unreadable")
	}
	return openClientFile(r.home, path)
}

func (r *AIAgentReconciler) handlerEdit(install bool) settingsEdit {
	group, _ := mcpHandler(r.Target, r.Executable)
	return handlerEdit(group, install)
}

func (r *AIAgentReconciler) handlerFile() string {
	if AIClient(r.Target) == model.AgentCodex {
		return filepath.Join(r.dir, "hooks.json")
	}
	return filepath.Join(r.dir, "settings.json")
}

// HookAction distinguishes a scheduled sync from an explicit operator request.
type HookAction uint8

const (
	SyncHooks HookAction = iota
	InstallHooks
	UninstallHooks
)

// Reconcile fetches the policy, applies or removes it, and reports the result.
// Without an authenticated directive it changes nothing. An explicit
// uninstall cannot remove an assigned policy.
func (r *AIAgentReconciler) Reconcile(ctx context.Context, action HookAction) (string, error) {
	if err := r.open(); err != nil {
		return "", err
	}
	defer func() { _ = r.home.Close() }()
	version := ""
	if r.absent() && r.state == nil {
		installed := false
		if version, installed = r.version(ctx); !installed {
			return "client not installed", nil
		}
	}
	ep, err := r.Fetcher.Fetch(ctx, r.CustomerID, r.DeviceID, CategoryAIAgent, r.Target)
	if err != nil {
		return "", err
	}
	if !ep.present() {
		if action != SyncHooks && r.state != nil && !r.state.Cleared {
			return "", errors.New("no policy update, keeping the current policy")
		}
		if action == UninstallHooks {
			if r.state != nil {
				if err := r.state.ownershipWarning(); err != nil {
					return "", err
				}
			}
			if r.inspectHandlers().present() {
				return "", errors.New("a policy hook is still present, explicit removal required")
			}
		}
		return "no policy update received, no changes made", nil
	}
	prior := r.state.policyFor(r.account, r.Target)
	p, err := decodeAIPolicy(ep.Policy)
	if err != nil || !r.addressed(ep, p) {
		if prior != nil && !prior.Clear {
			if err := r.report(ctx, aiReasonInvalidPolicy, prior.Hash, prior, nil); err != nil {
				return "", err
			}
		}
		return "", errAIPolicyInvalid
	}
	r.handlers = r.inspectHandlers()
	if p.Clear {
		if err := r.clear(ctx, ep.Policy, p, prior); err != nil {
			return "", err
		}
		return "no policy required", nil
	}
	if action == UninstallHooks {
		return "", errors.New("your organization still requires this hook. Remove the policy assignment first")
	}
	// Honor reporting changes even if the current launcher cannot run.
	if err := r.accept(ep.Policy, p.Clear); err != nil {
		r.fail(aiReasonWriteFailed, err)
		return "", errors.Join(err, r.report(ctx, aiReasonWriteFailed, p.Hash, p, nil))
	}
	counts := r.counts(p, prior)
	if r.Platform == model.PlatformWindows && r.Target != TargetCodexSkills {
		// A previous version can run the scan while the bootstrap points at
		// a different agent. Check that the callback understands this policy format.
		out, _, code, err := r.Exec.RunWithTimeout(ctx, 6*time.Second, r.Executable, HookVerb, hookPolicyProbe)
		if err != nil || code != 0 || out != hookPolicyFormat {
			r.fail(aiReasonUnsupportedClient, nil)
			return "", errors.Join(errors.New("the Windows launcher does not support this policy format"), r.report(ctx, aiReasonUnsupportedClient, p.Hash, p, counts))
		}
	}
	if warning := r.state.ownershipWarning(); warning != nil {
		r.warnf("%v", warning)
	}
	if version == "" {
		version, _ = r.version(ctx)
	}
	matched := r.apply(ctx, p.Rules, version)
	// A second command can appear while waiting for totals or a client reload.
	if !r.state.HookConflict && r.inspectHandlers().unrecorded {
		counts = nil
		if err := r.save(func(s *aiAgentState) { s.HookConflict = true }); err != nil {
			r.fail(aiReasonWriteFailed, err)
		}
	}
	if r.state.HookConflict {
		r.fail(aiReasonDrift, nil)
	}
	reason := aiReasonUnmatched
	if matched {
		reason = aiReasonVerified
	}
	for _, candidate := range aiReasonOrder {
		if r.reasons[candidate] {
			reason = candidate
			break
		}
	}
	err = r.report(ctx, reason, p.Hash, p, counts)
	if reason == aiReasonReloadUnverified {
		return "settings saved, reload not yet verified in running sessions", err
	}
	if action == InstallHooks && aiReasonState[reason] != StateCompliant {
		return "", errors.Join(fmt.Errorf("policy not verified (%s)", reason), err)
	}
	return reason, err
}

// version returns the client's version, "" when unknown, and whether its CLI is
// installed.
func (r *AIAgentReconciler) version(ctx context.Context) (string, bool) {
	return detector.AgentCLIVersion(ctx, r.Exec, r.Skipper, AIClient(r.Target))
}

// addressed checks the requested user and client against the response and its envelope.
func (r *AIAgentReconciler) addressed(ep EffectivePolicy, p *aiPolicy) bool {
	return p.CustomerID == r.CustomerID && p.DeviceID == r.DeviceID && p.UserToken == r.UserToken && p.Target == r.Target &&
		ep.Target == p.Target && ep.Clear == p.Clear && ep.Hash == p.Hash && ep.Enforcement == enforcementDMG
}

// accept stores a newly verified policy. The hook uses it from then on.
func (r *AIAgentReconciler) accept(policy json.RawMessage, clear bool) error {
	if r.stateErr != nil {
		r.warnf("%v", r.stateErr)
		return r.stateErr
	}
	lost := r.state == nil && r.handlers.present()
	return updateAIAgentState(r.account, r.Target, func(cur *aiAgentState) (*aiAgentState, error) {
		// Only a change since our fetch began can supersede the response. Never
		// let a timestamp from an editable cache prevent a successful repair.
		if (cur == nil) != (r.state == nil) || cur != nil && !samePolicy(cur.Policy, r.state.Policy) {
			return nil, errors.New("devicepolicy: policy changed during fetch")
		}
		next := &aiAgentState{OwnershipLost: lost}
		if cur != nil {
			*next = *cur
		}
		if !samePolicy(next.Policy, policy) {
			// Keep the last resolved denials until the new inventory is ready.
			if clear {
				next.SkillNames = nil
			}
			next.Policy = policy
		}
		// Resume counting only after discarding any disputed totals.
		next.HookConflict = r.handlers.unrecorded || next.HookConflict && !clear
		next.AccountID, next.Cleared = r.account, false
		r.state = next
		return next, nil
	})
}

// save stores a change to this run's record unless another run replaced it.
func (r *AIAgentReconciler) save(change func(*aiAgentState)) error {
	return updateAIAgentState(r.account, r.Target, func(cur *aiAgentState) (*aiAgentState, error) {
		if cur == nil && len(r.state.Policy) == 0 {
			change(r.state) // cleaning up after a lost record
			return nil, nil
		}
		if cur == nil || !samePolicy(cur.Policy, r.state.Policy) {
			return nil, errors.New("devicepolicy: the stored policy changed during this run")
		}
		next := *cur
		change(&next)
		r.state = &next
		return &next, nil
	})
}

// counts returns the current decision totals, nil when reporting is off or they
// are unavailable.
func (r *AIAgentReconciler) counts(p, prior *aiPolicy) *DecisionCounts {
	if !r.state.canCount(p) {
		if err := purgeActivity(r.Target, false); err != nil {
			r.warnf("could not remove decision totals: %v", err)
		} else if r.state.HookConflict && !r.handlers.unrecorded && !r.inspectHandlers().unrecorded {
			// A previous purge may have missed the lock. With no old totals,
			// the next decision or sync restarts this grant as incomplete.
			if err := r.save(func(s *aiAgentState) { s.HookConflict = false }); err != nil {
				r.warnf("could not resume decision totals: %v", err)
			}
		}
		return nil
	}
	newGrant := prior == nil && !r.state.OwnershipLost || prior != nil && prior.GrantID != p.GrantID
	counts, err := activityCounts(r.Target, p.GrantID, newGrant)
	if err != nil {
		r.warnf("decision totals are unavailable: %v", err)
	}
	return counts
}

func (r *AIAgentReconciler) report(ctx context.Context, reason, hash string, p *aiPolicy, counts *DecisionCounts) error {
	// A missing or disabled hook can leave clean-looking zeros even when calls
	// go through. Keep any decisions we did observe, even under a higher-priority error.
	if counts != nil && (r.reasons[aiReasonManagedConflict] || r.reasons[aiReasonUnsupportedClient] || r.reasons[aiReasonUntrustedHook]) {
		counts.Incomplete = true
	}
	rep := ComplianceReport{
		Category: CategoryAIAgent, Target: r.Target, State: aiReasonState[reason], EvaluatedHash: hash,
		AgentVersion: AgentVersion(), Platform: r.Platform, EvaluatedEnforcement: enforcementDMG,
		UserToken: r.UserToken, AIAgent: &AIAgentReport{Reason: reason, MCPCounts: counts},
	}
	if skillTarget(r.Target) {
		rep.AIAgent.MCPCounts, rep.AIAgent.SkillCounts = nil, counts
	}
	if p != nil {
		rep.AIAgent.ProfileID, rep.AIAgent.PolicyID, rep.AIAgent.GrantID = p.ProfileID, p.PolicyID, p.GrantID
	}
	if rep.State == StateCompliant {
		rep.AppliedHash = hash
	}
	return r.Reporter.Report(ctx, r.CustomerID, r.DeviceID, rep)
}

// apply converges the client's settings and hook, collecting reasons why the
// result is less than fully verified. matched means a rule applied to at least
// one registered server.
func (r *AIAgentReconciler) apply(ctx context.Context, rules *aiRules, version string) (matched bool) {
	if r.dirErr != nil && !r.absent() {
		r.fail(aiReasonUnsupportedSource, r.dirErr)
		return false
	}
	if skillTarget(r.Target) {
		return r.applySkills(ctx, rules, version)
	}
	if r.Target == TargetCodexMCP {
		return r.applyCodex(ctx, rules, version)
	}
	return r.applyClaude(ctx, rules, version)
}

func (r *AIAgentReconciler) applyClaude(ctx context.Context, rules *aiRules, version string) (matched bool) {
	if !detector.VersionAtLeast(version, aiClientFloor[AIClient(r.Target)]) {
		r.fail(aiReasonUnsupportedClient, nil)
		return false
	}
	inv := detector.InspectAgent(ctx, r.Exec, r.Skipper, AIClient(r.Target))
	edits, matched := r.planClaude(rules, inv)
	if !inv.HooksOff {
		edits = append(edits, r.handlerEdit(true))
	}
	if inv.HooksOff || inv.ProjectHooksOff {
		r.fail(aiReasonManagedConflict, nil)
	}
	// Claude Code runs a hook's own MCP call without asking any hook first. The
	// user's hook is left in place.
	if slices.ContainsFunc(inv.Callbacks, func(c detector.MCPCallback) bool { return !rules.admits(r.Target, c.Server, c.Tool) }) {
		r.fail(aiReasonUnsupportedSource, nil)
	}
	if _, _, err := r.edit(r.handlerFile(), edits); err != nil {
		r.fail(aiReasonWriteFailed, err)
	}
	return matched
}

func (r *AIAgentReconciler) applyCodex(ctx context.Context, rules *aiRules, version string) (matched bool) {
	floor := aiClientFloor[AIClient(r.Target)]
	if version != "" && !detector.VersionAtLeast(version, floor) {
		r.fail(aiReasonUnsupportedClient, nil)
		return false
	}
	inv := detector.InspectAgent(ctx, r.Exec, r.Skipper, AIClient(r.Target))
	restricted := inv.HooksOff
	if inv.ProjectHooksOff {
		r.fail(aiReasonManagedConflict, nil)
	}
	ctl, ctlErr := openCodexControl(ctx, r.dir)
	if ctl != nil {
		defer ctl.close()
		// The daemon runs the chats, so its version counts too.
		if version == "" || !detector.VersionAtLeast(ctl.version, floor) {
			version = ctl.version
		}
	}
	if !detector.VersionAtLeast(version, floor) {
		r.fail(aiReasonUnsupportedClient, ctlErr)
		return false
	}
	edits, labeled, matched, missingNative := r.planCodex(rules, inv)
	if err := r.save(func(s *aiAgentState) { s.Labeled = labeled }); err != nil {
		r.fail(aiReasonWriteFailed, err)
		return matched
	}
	config, _, err := r.edit(filepath.Join(r.dir, "config.toml"), edits)
	switch {
	case errors.Is(err, errSkippedEdit):
		r.fail(aiReasonUnsupportedSource, err)
	case err != nil:
		r.fail(aiReasonWriteFailed, err)
	}
	if config == nil {
		return matched
	}
	reason := aiReasonManagedConflict
	off, err := configedit.CodexHooksDisabled(config.doc.data)
	if err != nil || off {
		restricted, reason = true, aiReasonUnsupportedClient
	} else if ctl != nil && !restricted {
		if restricted, err = ctl.managedHooksOnly(); err != nil {
			r.fail(aiReasonUntrustedHook, err)
			return matched
		}
	}
	switch {
	case restricted:
		r.fail(reason, err)
		if missingNative && err == nil {
			r.fail(aiReasonUncoveredSource, nil)
		}
		if ctl != nil {
			if err := r.reload(ctl); err != nil {
				r.fail(aiReasonReloadUnverified, err)
			}
		}
	case ctl == nil:
		r.withoutCodexControl(ctlErr)
	default:
		r.activateCodexHook(ctx, ctl)
	}
	return matched
}

// withoutCodexControl leaves the hook as it is: with no daemon to approve and
// verify it, a new one would sit unapproved in the user's settings.
func (r *AIAgentReconciler) withoutCodexControl(cause error) {
	if r.handlers.current || r.handlers.previous {
		r.fail(aiReasonReloadUnverified, cause)
	} else {
		r.fail(aiReasonUntrustedHook, cause)
	}
}

// A previous command is safe to replace only when its ownership record
// survives. Another matching command can deny allowed calls or count twice.
type policyHandlers struct {
	current, previous, unrecorded bool
}

func (h policyHandlers) present() bool { return h.current || h.previous || h.unrecorded }

func (r *AIAgentReconciler) inspectHandlers() (found policyHandlers) {
	if r.Target == TargetCodexSkills {
		file, err := r.openFile(filepath.Join(r.dir, "config.toml"))
		if err != nil {
			found.unrecorded = r.state != nil && r.state.HookConflict
			return found
		}
		if hasSkillBlock(file.doc.data) {
			if r.state != nil && slices.ContainsFunc(r.state.Owned, func(o ownedEdit) bool { return o.at(file.rel, codexSkillPath) }) {
				found.previous = true
			} else {
				found.unrecorded = true
			}
		}
		return found
	}
	if r.Target == TargetClaudeSkills {
		return r.inspectSkillHandlers()
	}
	// A read error cannot prove that a previous conflict is resolved.
	found.unrecorded = r.state != nil && r.state.HookConflict
	file, err := r.openFile(r.handlerFile())
	if err != nil {
		return found
	}
	hooks, err := file.doc.entries(gjson.GetBytes(file.doc.data, "hooks.PreToolUse").Raw)
	if err != nil {
		return found
	}
	found.unrecorded = false
	current, _ := mcpHandler(r.Target, r.Executable)
	for _, hook := range hooks {
		switch {
		case hook == current:
			found.current = true
		case !isMCPHandler(r.Target, hook):
			continue
		case r.state != nil && slices.ContainsFunc(r.state.Owned, func(o ownedEdit) bool {
			return o.at(file.rel, handlerPath) && slices.Contains(o.Added, hook)
		}):
			found.previous = true
		default:
			found.unrecorded = true
		}
	}
	return found
}

// activateCodexHook installs the hook and has the daemon that owns the user's
// chats approve exactly that definition. A definition written here that did not
// end up approved is taken out again. One that is approved always stays.
func (r *AIAgentReconciler) activateCodexHook(ctx context.Context, ctl *codexControl) {
	path := r.handlerFile()
	before, err := r.openFile(path)
	if err != nil {
		r.fail(aiReasonWriteFailed, err)
		return
	}
	stateBefore := *r.state
	_, command := mcpHandler(r.Target, r.Executable)
	file, wrote, err := r.edit(path, []settingsEdit{r.handlerEdit(true)})
	if err != nil {
		r.fail(aiReasonWriteFailed, err)
		if !wrote {
			return
		}
	}
	result, err := ctl.activateHook(r.dir, command, path, r.state.ReloadPending, r.recordApproval)
	if result.reloaded {
		if err := r.save(func(s *aiAgentState) { s.ReloadPending = false }); err != nil {
			r.fail(aiReasonWriteFailed, err)
		}
	}
	if err != nil && !result.trusted {
		// The connection may have died after the approval took effect.
		if again, aerr := openCodexControl(ctx, r.dir); aerr == nil {
			hook, _ := again.policyHook(map[string]any{"cwds": []string{r.dir}}, command, path)
			result.trusted = hook != nil && hook.trusted()
			again.close()
		}
	}
	current := func(o ownedEdit) bool { return result.hook != nil && o.approves(result.hook) }
	if result.trusted {
		if !result.active {
			r.fail(aiReasonReloadUnverified, err)
		}
		// Approvals this agent gave to earlier definitions or positions.
		if err := r.dropApprovals(func(o ownedEdit) bool { return !current(o) }); err != nil {
			r.fail(aiReasonWriteFailed, err)
		}
	} else {
		r.fail(aiReasonUntrustedHook, err)
		if err := r.dropApprovals(current); err != nil {
			r.fail(aiReasonWriteFailed, err)
			return
		}
		if wrote {
			if err := file.restore(before); err != nil {
				r.fail(aiReasonWriteFailed, err)
			} else if err := r.save(func(s *aiAgentState) { s.Owned, s.CreatedFiles = stateBefore.Owned, stateBefore.CreatedFiles }); err != nil {
				r.fail(aiReasonWriteFailed, err)
			}
		}
		// The server settings still count for open chats.
		if err := r.reload(ctl); err != nil {
			r.fail(aiReasonReloadUnverified, err)
		}
	}
}

// reload makes the daemon load settings edits it has not confirmed yet.
func (r *AIAgentReconciler) reload(ctl *codexControl) error {
	if !r.state.ReloadPending {
		return nil
	}
	if err := ctl.reload(nil); err != nil {
		return err
	}
	return r.save(func(s *aiAgentState) { s.ReloadPending = false })
}

// refreshCodex makes a running daemon drop settings that were taken out. It
// starts none: without a daemon there is no open chat to refresh.
func (r *AIAgentReconciler) refreshCodex(ctx context.Context) error {
	if AIClient(r.Target) != model.AgentCodex || !r.state.ReloadPending {
		return nil
	}
	if r.dirErr != nil && !r.absent() {
		return r.dirErr
	}
	ctl, err := openCodexControl(ctx, r.dir)
	if errors.Is(err, errNoCodexDaemon) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("devicepolicy: open Codex chats still use the removed policy: %w", err)
	}
	defer ctl.close()
	return r.reload(ctl)
}

func (e ownedEdit) approves(h *codexHook) bool {
	return slices.Equal(e.Path, approvalPath(h.Key)) && e.Written == strconv.Quote(h.CurrentHash)
}

// recordApproval stores the change Codex is about to make to the user's config
// when it approves hook, with the approval that was there before.
func (r *AIAgentReconciler) recordApproval(hook *codexHook) error {
	file, err := r.openFile(filepath.Join(r.dir, "config.toml"))
	if err != nil {
		return err
	}
	path := approvalPath(hook.Key)
	var recorded, rest []ownedEdit
	for _, o := range r.state.Owned {
		if o.at(file.rel, path) {
			recorded = append(recorded, o)
		}
		if !o.at(file.rel, path) || !o.approves(hook) {
			rest = append(rest, o)
		}
	}
	value, err := file.doc.get(path)
	if err != nil {
		return err
	}
	if value, err = file.doc.base(value, recorded, nil); err != nil {
		return err
	}
	record := ownedEdit{File: file.rel, Path: path, Prior: value, Written: strconv.Quote(hook.CurrentHash),
		Created: max(createdBy(recorded), file.doc.missing(path))}
	if !record.valid(r.Target) {
		return errors.New("devicepolicy: unexpected form of a Codex hook approval")
	}
	return r.save(func(s *aiAgentState) {
		s.Owned = append(rest, record)
		s.noteCreated(file)
	})
}

// dropApprovals reverts the recorded approvals that match.
func (r *AIAgentReconciler) dropApprovals(match func(ownedEdit) bool) error {
	drop := func(o ownedEdit) bool { return o.isApproval() && match(o) }
	if !slices.ContainsFunc(r.state.Owned, drop) {
		return nil
	}
	_, _, err := r.editOwned(filepath.Join(r.dir, "config.toml"), nil, drop)
	return err
}

func (s *aiAgentState) noteCreated(file *clientFile) {
	if !file.existed && !slices.Contains(s.CreatedFiles, file.rel) {
		s.CreatedFiles = append(slices.Clone(s.CreatedFiles), file.rel)
	}
}

// restore puts back the content read before this run's change, unless someone
// else edited the file since.
func (c *clientFile) restore(before *clientFile) error {
	if !before.existed {
		return c.remove()
	}
	return c.write(before.source)
}

// errSkippedEdit marks settings whose form does not allow an edit. Every other
// edit of the file was still made.
var errSkippedEdit = errors.New("devicepolicy: a client setting could not be changed")

// edit brings one settings file to the wanted edits, reverting this agent's
// other changes to it. A hook that is not among the edits stays, and so does its
// approval. Ownership is stored before the file changes, so an interrupted run
// can still be undone.
func (r *AIAgentReconciler) edit(path string, edits []settingsEdit) (file *clientFile, wrote bool, err error) {
	return r.editOwned(path, edits, func(o ownedEdit) bool {
		return !o.isApproval() && !slices.Equal(o.Path, handlerPath) ||
			slices.ContainsFunc(edits, func(e settingsEdit) bool { return slices.Equal(e.path, o.Path) })
	})
}

func (r *AIAgentReconciler) editOwned(path string, edits []settingsEdit, managed func(ownedEdit) bool) (file *clientFile, wrote bool, err error) {
	for range 3 {
		if file, err = r.openFile(path); err != nil {
			return nil, wrote, err
		}
		var owned, rest []ownedEdit
		for _, o := range r.state.Owned {
			if o.File == file.rel && managed(o) {
				owned = append(owned, o)
			} else {
				rest = append(rest, o)
			}
		}
		records, skipped := file.update(edits, owned)
		if skipped != nil {
			skipped = fmt.Errorf("%w: %w", errSkippedEdit, skipped)
		}
		setOwned := func(list ...[]ownedEdit) error {
			return r.save(func(s *aiAgentState) {
				s.Owned = slices.Concat(list...)
				if file.changed() {
					s.noteCreated(file)
				}
			})
		}
		// Nothing is left in a file that exists only because of this agent.
		remove := skipped == nil && file.existed && file.blank() && len(records) == 0 && slices.Contains(r.state.CreatedFiles, file.rel) &&
			!slices.ContainsFunc(rest, func(o ownedEdit) bool { return o.File == file.rel })
		if AIClient(r.Target) == model.AgentCodex && !r.state.ReloadPending && (remove || file.changed()) {
			if err = r.save(func(s *aiAgentState) { s.ReloadPending = true }); err != nil {
				return file, wrote, err
			}
		}
		if remove {
			if err = file.remove(); errors.Is(err, errClientFileChanged) {
				continue
			} else if err != nil {
				return file, wrote, err
			}
			return file, true, r.save(func(s *aiAgentState) {
				s.Owned = rest
				s.CreatedFiles = slices.DeleteFunc(slices.Clone(s.CreatedFiles), func(f string) bool { return f == file.rel })
			})
		}
		if !file.changed() {
			return file, wrote, errors.Join(skipped, setOwned(rest, records))
		}
		if err = setOwned(rest, owned, records); err != nil {
			return file, wrote, err
		}
		if err = file.commit(); errors.Is(err, errClientFileChanged) {
			continue
		} else if err != nil {
			return file, wrote, err
		}
		wrote = true
		if err = setOwned(rest, records); err != nil {
			return file, wrote, err
		}
		// Read back: applying the same edits to the file must change nothing.
		if err = file.load(); err != nil {
			return file, wrote, err
		}
		if _, err := file.update(edits, records); (err != nil) != (skipped != nil) || file.changed() {
			r.fail(aiReasonDrift, err)
		}
		return file, wrote, skipped
	}
	return file, wrote, err
}

// sharesLabel reports whether a differently named server that the rules admit
// has the same label as name.
func sharesLabel(target string, rules *aiRules, servers []detector.MCPRegistration, name string) bool {
	other := func(s string) bool {
		return s != name && mcpLabel(target, s) == mcpLabel(target, name) && rules.admitsServer(target, s)
	}
	return slices.ContainsFunc(servers, func(s detector.MCPRegistration) bool { return other(s.Name) }) ||
		slices.ContainsFunc(rules.Servers, other) || slices.ContainsFunc(rules.Tools, func(g aiToolRules) bool { return other(g.Server) })
}

// A user can switch config directories between scans. Keep ownership
// records from other profiles only for cleanup in their original files.
func (r *AIAgentReconciler) priorEdits(filename string) []ownedEdit {
	path := filepath.Join(r.dir, filename)
	var edits []ownedEdit
	for _, edit := range r.state.Owned {
		if filepath.Join(r.home.Path(), edit.File) == path {
			edits = append(edits, edit)
		}
	}
	return edits
}

// An unreadable project can hide an existing server. Recheck prior denials
// against the current allowlist. The user may own either half of the pair.
func (r *aiRules) priorClaudeDenials(owned []ownedEdit) (names, permissions []string) {
	for _, edit := range owned {
		switch {
		case slices.Equal(edit.Path, []string{"deniedMcpServers"}):
			for _, entry := range edit.Added {
				name := gjson.Get(entry, "serverName").String()
				if validClaudeDenial(name) && !r.admitsServer(TargetClaudeMCP, name) {
					names = append(names, entry)
				}
			}
		case slices.Equal(edit.Path, []string{"permissions", "deny"}):
			for _, entry := range edit.Added {
				tool := strings.TrimPrefix(gjson.Parse(entry).String(), "mcp__")
				label, wildcard := strings.CutSuffix(tool, "__*")
				if wildcard && label != "" && label == mcpLabel(TargetClaudeMCP, label) && !containsLabel(TargetClaudeMCP, r.Servers, label) {
					permissions = append(permissions, entry)
				}
			}
		}
	}
	return names, permissions
}

// planClaude turns the rules into Claude Code's own settings. A blocked server
// is denied whether or not it is registered yet.
func (r *AIAgentReconciler) planClaude(rules *aiRules, inv detector.AgentInventory) (edits []settingsEdit, matched bool) {
	var blocked, names, permissions []string
	if rules.Mode == aiModeBlock {
		blocked = slices.Clone(rules.Servers)
	} else if !inv.Complete {
		names, permissions = rules.priorClaudeDenials(r.priorEdits("settings.json"))
	}
	for _, s := range inv.Servers {
		admitted := rules.admitsServer(r.Target, s.Name)
		if !admitted && !slices.Contains(blocked, s.Name) {
			blocked = append(blocked, s.Name)
		}
		matched = matched || !admitted || rules.toolRules(r.Target, s.Name) != nil
	}
	addDeny := func(server, method string) {
		if sharesLabel(r.Target, rules, inv.Servers, server) {
			r.fail(aiReasonAmbiguousName, nil)
			return
		}
		permissions = append(permissions, jsonString("mcp__"+mcpLabel(r.Target, server)+"__"+method))
	}
	for _, name := range blocked {
		if validClaudeDenial(name) {
			names = append(names, serverEntry(name))
		} else {
			r.fail(aiReasonUnsupportedSource, nil)
		}
		// Only internal spaces with an unambiguous tool label are verified.
		// Keep the exact denial for the other extended registration names.
		if strings.ContainsAny(name, " /@") {
			label := mcpLabel(r.Target, name)
			if strings.ContainsAny(name, "/@") || strings.Contains(label, "__") || strings.HasSuffix(label, "_") {
				r.fail(aiReasonUnsupportedSource, nil)
			}
		}
		addDeny(name, "*")
	}
	for _, g := range rules.Tools {
		for _, tool := range g.Names {
			addDeny(g.Server, mcpLabel(r.Target, tool))
		}
	}
	if !inv.Complete {
		r.fail(aiReasonUnsupportedSource, nil)
	}
	return []settingsEdit{{path: []string{"deniedMcpServers"}, add: names}, {path: []string{"permissions", "deny"}, add: permissions}}, matched
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// planCodex turns the rules into Codex's own server settings. Only a server the
// user's config fully defines, or one from an installed plugin, has a place for
// them. labeled lists registrations proven to be alone behind their label.
func (r *AIAgentReconciler) planCodex(rules *aiRules, inv detector.AgentInventory) (edits []settingsEdit, labeled []string, matched, missingNative bool) {
	servers, complete := inv.Servers, inv.Complete
	if !complete {
		r.fail(aiReasonUnsupportedSource, nil)
		// A partial plugin scan is not an uninstall. Reapply the current
		// rules to plugin servers whose native settings we already own.
		for _, edit := range r.priorEdits("config.toml") {
			if path := edit.Path; len(path) == 5 && path[0] == "plugins" && path[2] == "mcp_servers" {
				servers = append(servers, detector.MCPRegistration{Plugin: path[1], Name: path[3]})
			}
		}
	}
	type identity struct{ name, plugin string }
	behind := map[string]map[identity]bool{}
	for _, s := range servers {
		label := mcpLabel(r.Target, s.Name)
		if behind[label] == nil {
			behind[label] = map[identity]bool{}
		}
		behind[label][identity{s.Name, s.Plugin}] = true
	}
	for i, s := range servers {
		label, group := mcpLabel(r.Target, s.Name), rules.toolRules(r.Target, s.Name)
		admitted := rules.admitsServer(r.Target, s.Name)
		named := group != nil || containsLabel(r.Target, rules.Servers, s.Name)
		if named && len(behind[label]) > 1 {
			r.fail(aiReasonAmbiguousName, nil)
		}
		if named && complete && label != s.Name && len(behind[label]) == 1 && !slices.Contains(labeled, s.Name) {
			labeled = append(labeled, s.Name)
		} else if rules.Mode == aiModeAllow && admitted && label != s.Name && !complete {
			r.fail(aiReasonAmbiguousName, nil) // the hook cannot tell it is allowed
		}
		if admitted && group == nil {
			continue
		}
		matched = true
		if slices.Index(servers, s) != i {
			continue
		}
		var path []string
		switch {
		case s.UserConfig:
			path = []string{"mcp_servers", s.Name}
		case s.Plugin != "":
			path = []string{"plugins", s.Plugin, "mcp_servers", s.Name}
		default:
			r.fail(aiReasonUnsupportedSource, nil)
			// Another registration with the same name may still have a user setting.
			if complete && !slices.Contains(servers, detector.MCPRegistration{Name: s.Name, UserConfig: true}) {
				missingNative = true
				if slices.Contains(inv.ServersInProjectsWithHooksOff, s.Name) {
					r.fail(aiReasonUncoveredSource, nil)
				}
			}
			continue
		}
		edit := settingsEdit{path: append(path, "enabled"), replace: func(string) (string, error) { return "false", nil }}
		if admitted {
			names := make([]string, len(group.Names))
			for i, n := range group.Names {
				names[i] = jsonString(n)
			}
			edit = settingsEdit{path: append(path, "disabled_tools"), add: names}
		}
		edits = append(edits, edit)
	}
	return edits, labeled, matched, missingNative
}

// clear removes the recorded edits and our exact hook. A missing record
// prevents us from confirming that all native restrictions were restored.
func (r *AIAgentReconciler) clear(ctx context.Context, policy json.RawMessage, p, prior *aiPolicy) error {
	if r.state == nil && !r.handlers.present() {
		return nil
	}
	cleared := r.state != nil && r.state.Cleared && prior != nil && prior.Clear && samePolicy(r.state.Policy, policy)
	if cleared && r.state.HookConflict == r.handlers.unrecorded && !r.handlers.current {
		return r.state.ownershipWarning()
	}
	// The hook passes from here on, whatever happens to the rest.
	err := r.accept(policy, p.Clear)
	if err == nil {
		err = errors.Join(purgeActivity(r.Target, false), r.cleanup())
		err = errors.Join(err, r.refreshCodex(ctx))
	}
	if err != nil {
		r.fail(aiReasonWriteFailed, err)
		return errors.Join(err, r.report(ctx, aiReasonWriteFailed, "", nil, nil))
	}
	// Settings may have changed while waiting for the totals lock or reload.
	conflict := r.inspectHandlers().present()
	reason := aiReasonRemoved
	if r.state.OwnershipLost || conflict {
		reason = aiReasonWriteFailed
	} else if p.Reason == aiClearConsentRevoked {
		reason = aiClearConsentRevoked
	}
	if !cleared || !r.state.OwnershipLost {
		if err := r.report(ctx, reason, "", nil, nil); err != nil {
			return err
		}
	}
	err = r.save(func(s *aiAgentState) { s.Cleared, s.Labeled, s.HookConflict = true, nil, conflict })
	return errors.Join(err, r.state.ownershipWarning())
}

func (s *aiAgentState) ownershipWarning() error {
	var warning error
	if s.HookConflict {
		warning = errors.New("unresolved AI agent policy hook conflict. Review the client's hook settings")
	}
	if s.OwnershipLost {
		warning = errors.Join(warning, errors.New("the record of earlier changes is missing. Review the client's native AI agent settings before confirming removal"))
	}
	return warning
}

// cleanup reverts every recorded change and removes the hook, also one whose
// record was lost.
func (r *AIAgentReconciler) cleanup() error {
	files := []string{}
	add := func(rel string) {
		if path := filepath.Join(r.home.Path(), rel); !slices.Contains(files, path) {
			files = append(files, path)
		}
	}
	for _, o := range r.state.Owned {
		add(o.File)
	}
	for _, rel := range r.state.CreatedFiles {
		add(rel)
	}
	if rel, err := filepath.Rel(r.home.Path(), r.handlerFile()); r.Target != TargetCodexSkills && err == nil && filepath.IsLocal(rel) {
		add(rel)
	}
	var errs error
	for _, path := range files {
		var edits []settingsEdit
		if r.Target == TargetClaudeSkills {
			edits = r.skillHandlers(nil)
		} else if !skillTarget(r.Target) && strings.HasSuffix(path, ".json") { // also in a folder the client used before
			edits = []settingsEdit{r.handlerEdit(false)}
		}
		_, _, err := r.editOwned(path, edits, func(ownedEdit) bool { return true })
		errs = errors.Join(errs, err)
	}
	return errs
}

// RemoveAIAgentPolicy takes this agent's changes out of every client of the
// current user, for an uninstall. A hook left behind would point at a missing
// program and block covered calls. executable is the program the hook runs.
func RemoveAIAgentPolicy(ctx context.Context, exec executor.Executor, skipper *tcc.Skipper, executable string) error {
	var errs error
	for _, target := range AIAgentTargets {
		r := &AIAgentReconciler{Exec: exec, Skipper: skipper, Target: target, Executable: executable}
		if err := r.open(); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		handlers := r.inspectHandlers()
		if r.state != nil || handlers.present() {
			if r.state == nil {
				r.state = &aiAgentState{OwnershipLost: true}
			}
			err := r.stateErr
			if err == nil {
				err = errors.Join(r.cleanup(), purgeActivity(target, true))
				err = errors.Join(err, r.refreshCodex(ctx))
			}
			if err == nil {
				err = ClearAppliedState(CategoryAIAgent, target)
			}
			r.state.HookConflict = handlers.unrecorded
			errs = errors.Join(errs, err, r.state.ownershipWarning())
		}
		_ = r.home.Close()
	}
	return errs
}
