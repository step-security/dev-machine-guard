package devicepolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
)

// java_compiled_v1.json is the Agent API's compiled policy; keep its bytes and
// digest shared.
const javaCompiledDigest = "576b05ce203bf48f94a5a735f0822ce4dcd6f1ed9de166cc4f469d1ab10f977f"

func javaCompiled(t *testing.T, apiKey string) []byte {
	t.Helper()
	raw := mustReadFile(t, filepath.Join("testdata", "java_compiled_v1.json"))
	return bytes.Replace(raw, []byte(`"api_key":"fixture"`), []byte(`"api_key":"`+apiKey+`"`), 1)
}

func javaTestPolicy(t *testing.T, hash, enforcement, apiKey string) EffectivePolicy {
	t.Helper()
	return EffectivePolicy{
		Category: CategoryPackageConfig, Target: TargetJava, Hash: hash, Enforcement: enforcement,
		Policy: javaCompiled(t, apiKey),
	}
}

func javaClearPolicy() EffectivePolicy {
	return EffectivePolicy{Category: CategoryPackageConfig, Target: TargetJava, Clear: true}
}

func TestParseJavaPolicy(t *testing.T) {
	for _, tc := range []struct{ key, digest string }{
		{"fixture", javaCompiledDigest},
		{"rotated-fixture", "7ece6eda62bd8aff889e59b628050b9da930f719c9c94a2eaf57b60bc2900322"},
	} {
		raw := javaCompiled(t, tc.key)
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != tc.digest {
			t.Fatalf("%s policy digest = %x, want %s", tc.key, sum, tc.digest)
		}
		policy, err := ParseJavaPolicy(raw, "TESTSERIAL")
		if err != nil {
			t.Fatal(err)
		}
		if policy.RegistryURL != "https://registry.example.invalid/java" || policy.DeviceToken() != tc.key+"::dev:TESTSERIAL" {
			t.Fatalf("parsed %s policy = %q, token %q", tc.key, policy.RegistryURL, policy.DeviceToken())
		}
	}

	const url = `"registry_url":"https://registry.example.invalid/java"`
	tests := []struct{ name, old, new string }{
		{"clients omitted", `"clients":["maven"],`, ``},
		{"clients null", `["maven"]`, `null`},
		{"clients empty", `["maven"]`, `[]`},
		{"gradle only", `["maven"]`, `["gradle"]`},
		{"maven and gradle", `["maven"]`, `["maven","gradle"]`},
		{"capitalized client", `["maven"]`, `["Maven"]`},
		{"capitalized clients key", `"clients"`, `"Clients"`},
		{"capitalized scheme key", `"scheme"`, `"Scheme"`},
		{"duplicate client", `["maven"]`, `["maven","maven"]`},
		{"clients string", `["maven"]`, `"maven"`},
		{"extra key", `"ecosystem":"java"`, `"ecosystem":"java","extra":1`},
		{"duplicate key", `"ecosystem":"java"`, `"ecosystem":"java","ecosystem":"java"`},
		{"trailing value", ``, ` {}`},
		{"wrong ecosystem", `"ecosystem":"java"`, `"ecosystem":"maven"`},
		{"wrong scheme", `"scheme":"stepsecurity_device_token"`, `"scheme":"basic"`},
		{"empty key", `"api_key":"fixture"`, `"api_key":""`},
		{"markup key", `"api_key":"fixture"`, `"api_key":"fix<ture"`},
		{"trailing slash", url, `"registry_url":"https://registry.example.invalid/java/"`},
		{"escaped path", url, `"registry_url":"https://registry.example.invalid/%6Aava"`},
		{"port", url, `"registry_url":"https://registry.example.invalid:8443/java"`},
		{"userinfo", url, `"registry_url":"https://user@registry.example.invalid/java"`},
		{"http", url, `"registry_url":"http://registry.example.invalid/java"`},
		{"query", url, `"registry_url":"https://registry.example.invalid/java?x=1"`},
		{"wrong path", url, `"registry_url":"https://registry.example.invalid/maven"`},
	}
	compiled := javaCompiled(t, "fixture")
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := append(bytes.Clone(compiled), tc.new...)
			if tc.old != "" {
				raw = bytes.Replace(compiled, []byte(tc.old), []byte(tc.new), 1)
			}
			if bytes.Equal(raw, compiled) {
				t.Fatal("row did not change the policy")
			}
			if _, err := ParseJavaPolicy(raw, "TESTSERIAL"); err == nil {
				t.Fatal("policy parsed")
			}
		})
	}
	for _, device := range []string{"", "TEST<SERIAL", strings.Repeat("S", npmrcMaxSerialBytes+1)} {
		if _, err := ParseJavaPolicy(compiled, device); err == nil {
			t.Errorf("device %q parsed", device)
		}
	}
}

// TestJavaObservedGolden pins the report body the Agent API validates. The
// invalid cases are data for the API's validator.
func TestJavaObservedGolden(t *testing.T) {
	var golden struct {
		Valid   []json.RawMessage `json:"valid"`
		Invalid []struct {
			Name string `json:"name"`
			Raw  string `json:"raw"`
		} `json:"invalid"`
	}
	decoder := json.NewDecoder(bytes.NewReader(mustReadFile(t, filepath.Join("testdata", "java_observed_v1.json"))))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&golden); err != nil {
		t.Fatal(err)
	}
	samples := []MavenObserved{mavenAllMatch, {authTokenMismatch, authTokenMatch, authTokenAbsent}, mavenUnreadable}
	if len(golden.Valid) != len(samples) || len(golden.Invalid) != 10 {
		t.Fatalf("golden has %d valid and %d invalid cases", len(golden.Valid), len(golden.Invalid))
	}
	for i, sample := range samples {
		reporter := &coordinatorReporter{}
		if err := (&JavaCoordinator{Reporter: reporter}).report(context.Background(), EffectivePolicy{}, StateCompliant, &sample); err != nil {
			t.Fatal(err)
		}
		if got := reporter.reports[0].Observed; !bytes.Equal(got, golden.Valid[i]) {
			t.Errorf("observed = %s, want %s", got, golden.Valid[i])
		}
	}
}

// newJavaTestCoordinator runs the coordinator against a real temporary home.
func newJavaTestCoordinator(t *testing.T) (*JavaCoordinator, *coordinatorReporter, string, *strings.Builder) {
	t.Helper()
	withTempCache(t)
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	current.HomeDir = home
	normalizeSecureTestUser(t, current)
	mock := executor.NewMock()
	mock.SetGOOS(runtime.GOOS)
	mock.SetUsername(current.Username)
	mock.SetHomeDir(home)
	reporter := &coordinatorReporter{}
	logs := &strings.Builder{}
	logf := func(format string, args ...any) { fmt.Fprintf(logs, format+"\n", args...) }
	c := &JavaCoordinator{
		Reporter: reporter, Exec: &coordinatorUserExecutor{Mock: mock, user: current},
		CustomerID: "cust", DeviceID: "TESTSERIAL", Platform: runtime.GOOS, Logf: logf, Warnf: logf,
	}
	return c, reporter, home, logs
}

func runJava(c *JavaCoordinator, policy EffectivePolicy) error {
	c.Fetcher = javaFixedFetcher{policy: policy}
	return c.Reconcile(context.Background())
}

func mustRunJava(t *testing.T, c *JavaCoordinator, policy EffectivePolicy) {
	t.Helper()
	if err := runJava(c, policy); err != nil {
		t.Fatal(err)
	}
}

// writeMavenSettings seeds ~/.m2/settings.xml with the protection a writer
// gives the folder and the file. On Windows a plain create would inherit the
// temporary directory's DACL instead.
func writeMavenSettings(t *testing.T, home string, data []byte) {
	t.Helper()
	m2 := filepath.Join(home, ".m2")
	settings := filepath.Join(m2, "settings.xml")
	if err := os.MkdirAll(m2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, data, 0o600); err != nil {
		t.Fatal(err)
	}
	h := newSecureTestHome(t, home)
	for _, path := range []string{m2, settings} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		mode := secureuserfile.FileMode
		if path == m2 {
			mode = secureuserfile.ParentMode
		}
		err = h.ApplyMetadata(f, mode, path == m2)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func seedMavenSettings(t *testing.T, home, corpusInput string) []byte {
	t.Helper()
	data := mustReadFile(t, filepath.Join("testdata", "maven-settings", corpusInput))
	writeMavenSettings(t, home, data)
	return data
}

func mavenOwnedID(t *testing.T, home string) string {
	t.Helper()
	layout, refusal := configaudit.ScanMavenSettings(mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")))
	if layout == nil || refusal != "" {
		t.Fatalf("settings.xml refused: %q", refusal)
	}
	return layout.OwnedID(configaudit.MavenLaneDMG)
}

func observedJSON(o MavenObserved) string {
	body := JavaObserved{Ecosystem: "java"}
	body.Clients.Maven = o
	data, _ := json.Marshal(body)
	return string(data)
}

func lastJavaReport(t *testing.T, reporter *coordinatorReporter, want int) ComplianceReport {
	t.Helper()
	if len(reporter.reports) != want {
		t.Fatalf("reports = %d, want %d", len(reporter.reports), want)
	}
	return reporter.reports[want-1]
}

// mavenResidue lists the scratch and backup files left in ~/.m2.
func mavenResidue(t *testing.T, home string) []string {
	t.Helper()
	residue, err := filepath.Glob(filepath.Join(home, ".m2", "*.dmg-*"))
	if err != nil {
		t.Fatal(err)
	}
	return residue
}

func TestJavaCoordinator_RealLifecycle(t *testing.T) {
	c, reporter, home, logs := newJavaTestCoordinator(t)
	settings := filepath.Join(home, ".m2", "settings.xml")
	jar := filepath.Join(home, ".m2", "repository", "org", "example", "a.jar")
	if err := os.MkdirAll(filepath.Dir(jar), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jar, []byte("jar"), 0o600); err != nil {
		t.Fatal(err)
	}
	user := "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">\n  <profiles>\n    <profile>\n      <id>user</id>\n    </profile>\n  </profiles>\n</settings>\n"
	writeMavenSettings(t, home, []byte(user))
	policy := javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture")
	expectReport := func(n int, state, applied string) {
		t.Helper()
		report := lastJavaReport(t, reporter, n)
		if report.State != state || report.AppliedHash != applied || string(report.Observed) != observedJSON(mavenAllMatch) {
			t.Fatalf("report %d = %s applied %q observed %s", n, report.State, report.AppliedHash, report.Observed)
		}
	}

	mustRunJava(t, c, policy)
	expectReport(1, StateCompliant, "sha256:H")
	id := mavenOwnedID(t, home)
	before, err := os.Stat(settings)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm() != 0o600 {
		t.Fatalf("settings.xml mode = %v, want 0600", before.Mode().Perm())
	}
	mustRunJava(t, c, policy)
	expectReport(2, StateCompliant, "sha256:H")
	after, err := os.Stat(settings)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("a converged run rewrote settings.xml")
	}

	reports := 2
	for _, drift := range []struct{ name, old, new string }{
		{"url removed", "<url>https://registry.example.invalid/java</url>", ""},
		{"password altered", "fixture::dev:TESTSERIAL", "fixture::dev:OTHER"},
		{"username removed", "<username>step-security</username>", ""},
	} {
		data := mustReadFile(t, settings)
		if err := os.WriteFile(settings, bytes.Replace(data, []byte(drift.old), []byte(drift.new), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		mustRunJava(t, c, policy)
		expectReport(reports+1, StateDriftDetected, "sha256:H")
		mustRunJava(t, c, policy)
		expectReport(reports+2, StateCompliant, "sha256:H")
		reports += 2
		if got := mavenOwnedID(t, home); got != id {
			t.Fatalf("%s: owned ID changed from %s to %s", drift.name, id, got)
		}
	}

	rotated := javaTestPolicy(t, "sha256:R", enforcementDMG, "rotated-fixture")
	mustRunJava(t, c, rotated)
	reports++
	expectReport(reports, StateCompliant, "sha256:R")
	if got := mavenOwnedID(t, home); got != id {
		t.Fatalf("rotation changed the owned ID from %s to %s", id, got)
	}
	if !bytes.Contains(mustReadFile(t, settings), []byte("<password>rotated-fixture::dev:TESTSERIAL</password>")) {
		t.Fatal("rotation did not write the new token")
	}
	if residue := mavenResidue(t, home); len(residue) != 0 {
		t.Fatalf("backups remain after rotation: %v", residue)
	}
	if state, ok := ReadAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget); !ok || state.AppliedHash != "sha256:R" {
		t.Fatalf("state = %+v, %v", state, ok)
	}

	stateFile, err := os.ReadFile(CachePath())
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := json.Marshal(reporter.reports)
	for _, leaked := range []string{"fixture", "::dev:", id} {
		for name, data := range map[string]string{"state": string(stateFile), "reports": string(sent), "logs": logs.String()} {
			if strings.Contains(data, leaked) {
				t.Fatalf("%s leaked %q", name, leaked)
			}
		}
	}

	mustRunJava(t, c, javaClearPolicy())
	data := string(mustReadFile(t, settings))
	if strings.Contains(data, "java maven dmg") || strings.Contains(data, "rotated-fixture") || !strings.Contains(data, "<id>user</id>") {
		t.Fatalf("clear left:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(home, ".m2", ".stepsecurity-java-maven.lock")); err != nil {
		t.Fatalf("clear removed the lock file: %v", err)
	}
	if residue := mavenResidue(t, home); len(residue) != 0 {
		t.Fatalf("clear left %v", residue)
	}
	if _, ok := ReadAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget); ok {
		t.Fatal("clear kept the ownership state")
	}
	mustRunJava(t, c, EffectivePolicy{})
	if got := string(mustReadFile(t, settings)); got != data {
		t.Fatal("an omitted directive changed settings.xml")
	}
	lastJavaReport(t, reporter, reports)

	mustRunJava(t, c, policy)
	expectReport(reports+1, StateCompliant, "sha256:H")
	id = mavenOwnedID(t, home)
	if err := os.Remove(settings); err != nil {
		t.Fatal(err)
	}
	mustRunJava(t, c, policy)
	expectReport(reports+2, StateDriftDetected, "sha256:H")
	if got := mavenOwnedID(t, home); got == id || got == "" {
		t.Fatalf("rewrite after deletion kept ID %q", got)
	}
	if got := string(mustReadFile(t, jar)); got != "jar" {
		t.Fatalf("local repository changed: %q", got)
	}
}

func TestJavaCoordinator_States(t *testing.T) {
	absent := MavenObserved{authTokenAbsent, authTokenAbsent, authTokenAbsent}
	tests := []struct {
		name        string
		input       string
		enforcement string
		apiKey      string
		wantState   string
		wantObs     *MavenObserved
	}{
		{"parse failure", "", enforcementDMG, "", StatePolicyNotApplied, nil},
		{"pre-layout refusal", "refuse-doctype.xml", enforcementDMG, "fixture", StateVerificationFailed, &mavenUnreadable},
		{"central conflict", "refuse-mirror-central.xml", enforcementDMG, "fixture", StatePolicyNotApplied, &absent},
		{"both lanes in DMG channel", "refuse-both-lanes.xml", enforcementDMG, "fixture", StatePolicyNotApplied, &MavenObserved{authTokenMatch, authTokenMismatch, authTokenMatch}},
		{"MDM pair in DMG channel", "audit-mdm-converged.xml", enforcementDMG, "fixture", StateMDMManaged, &mavenAllMatch},
		{"MDM pair with an old key", "audit-mdm-converged.xml", enforcementDMG, "rotated-fixture", StateMDMManaged, &MavenObserved{authTokenMatch, authTokenMatch, authTokenMismatch}},
		{"mixed markers", "refuse-mixed-markers.xml", enforcementDMG, "fixture", StatePolicyNotApplied, &MavenObserved{authTokenAbsent, authTokenMismatch, authTokenMatch}},
		{"MDM channel complete", "audit-mdm-converged.xml", enforcementMDM, "fixture", StateMDMManaged, &mavenAllMatch},
		{"MDM channel absent", "", enforcementMDM, "fixture", StatePolicyNotApplied, &absent},
		{"MDM channel with only a DMG pair", "audit-converged.xml", enforcementMDM, "fixture", StatePolicyNotApplied, &absent},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, reporter, home, _ := newJavaTestCoordinator(t)
			var seed []byte
			if tc.input != "" {
				seed = seedMavenSettings(t, home, tc.input)
			}
			_ = runJava(c, javaTestPolicy(t, "sha256:H", tc.enforcement, tc.apiKey))
			report := lastJavaReport(t, reporter, 1)
			want := ""
			if tc.wantObs != nil {
				want = observedJSON(*tc.wantObs)
			}
			if report.State != tc.wantState || report.AppliedHash != "" || report.EvaluatedHash != "sha256:H" || string(report.Observed) != want {
				t.Fatalf("report = %s applied %q evaluated %q observed %s, want %s %s", report.State, report.AppliedHash, report.EvaluatedHash, report.Observed, tc.wantState, want)
			}
			if seed == nil {
				if _, err := os.Stat(filepath.Join(home, ".m2")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("observe-only run created ~/.m2: %v", err)
				}
			} else if got := mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")); !bytes.Equal(got, seed) {
				t.Fatalf("observe-only run changed settings.xml:\n%s", got)
			}
			if _, err := os.Stat(filepath.Join(home, ".m2", ".stepsecurity-java-maven.lock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("observe-only run created the lock file: %v", err)
			}
			if _, ok := ReadAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget); ok {
				t.Fatal("observe-only run wrote ownership state")
			}
		})
	}
}

// TestJavaCoordinator_MDMDrift checks that a recognized MDM pair reports drift
// in its fields or file protection as mdm_managed, while a contested route is
// not MDM's.
func TestJavaCoordinator_MDMDrift(t *testing.T) {
	tests := []struct {
		name, old, new string
		mode           os.FileMode
		wantState      string
	}{
		{"owned mirror ID removed", "<id>stepsecurity-00000000000000000000000000000000</id>", "", 0o600, StateMDMManaged},
		{"file readable by others", "", "", 0o644, StateMDMManaged},
		{"user mirror takes central", "<mirrors>", "<mirrors>\n    <mirror><id>user</id><url>https://mirror.example.invalid</url><mirrorOf>*</mirrorOf></mirror>", 0o600, StatePolicyNotApplied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mode != 0o600 && runtime.GOOS == "windows" {
				t.Skip("POSIX file mode")
			}
			c, reporter, home, _ := newJavaTestCoordinator(t)
			seed := mustReadFile(t, filepath.Join("testdata", "maven-settings", "audit-mdm-converged.xml"))
			if tc.old != "" {
				seed = bytes.Replace(seed, []byte(tc.old), []byte(tc.new), 1)
			}
			writeMavenSettings(t, home, seed)
			settings := filepath.Join(home, ".m2", "settings.xml")
			if err := os.Chmod(settings, tc.mode); err != nil {
				t.Fatal(err)
			}
			_ = runJava(c, javaTestPolicy(t, "sha256:H", enforcementMDM, "fixture"))
			report := lastJavaReport(t, reporter, 1)
			want := observedJSON(MavenObserved{authTokenMatch, authTokenMismatch, authTokenMatch})
			if report.State != tc.wantState || report.AppliedHash != "" || string(report.Observed) != want {
				t.Fatalf("report = %s applied %q observed %s, want %s %s", report.State, report.AppliedHash, report.Observed, tc.wantState, want)
			}
			if got := mustReadFile(t, settings); !bytes.Equal(got, seed) {
				t.Fatalf("MDM channel changed settings.xml:\n%s", got)
			}
		})
	}
}

// TestJavaCoordinator_SymlinkedSettingsRefused checks that a settings.xml
// linked elsewhere is neither written nor cleared through the link.
func TestJavaCoordinator_SymlinkedSettingsRefused(t *testing.T) {
	c, reporter, home, _ := newJavaTestCoordinator(t)
	targetDir := filepath.Join(home, "dotfiles", "maven")
	seed := mustReadFile(t, filepath.Join("testdata", "maven-settings", "uninstall-dmg-pair.xml"))
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "settings.xml"), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".m2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "dotfiles", "maven", "settings.xml"), filepath.Join(home, ".m2", "settings.xml")); err != nil {
		t.Skipf("symlink: %v", err)
	}

	_ = runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture"))
	if report := lastJavaReport(t, reporter, 1); report.State != StateVerificationFailed || report.AppliedHash != "" || string(report.Observed) != observedJSON(mavenUnreadable) {
		t.Fatalf("report = %s applied %q observed %s", report.State, report.AppliedHash, report.Observed)
	}
	if err := WriteAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget, AppliedTargetState{AppliedHash: "sha256:H"}); err != nil {
		t.Fatal(err)
	}
	if err := runJava(c, javaClearPolicy()); err == nil {
		t.Fatal("clear through a symlink returned no error")
	}
	if _, kept := ReadAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget); !kept {
		t.Fatal("refused clear dropped state")
	}
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !bytes.Equal(mustReadFile(t, filepath.Join(targetDir, "settings.xml")), seed) {
		t.Fatalf("link target changed: %d entries", len(entries))
	}
}

// TestJavaCoordinator_ExistingMavenFolder checks that the folder Maven creates
// under umask 002 is used as it is, and that a folder the user cannot write is
// refused by the system without a change.
func TestJavaCoordinator_ExistingMavenFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX folder modes")
	}
	tests := []struct {
		name             string
		homeMode, m2Mode os.FileMode
		wantState        string
	}{
		{"stock group-writable folder", 0o750, 0o775, StateCompliant},
		{"folder the user cannot write", 0o750, 0o555, StateWriteFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantState == StateWriteFailed && os.Geteuid() == 0 {
				t.Skip("root writes any folder")
			}
			c, reporter, home, _ := newJavaTestCoordinator(t)
			m2 := filepath.Join(home, ".m2")
			if err := os.Mkdir(m2, 0o700); err != nil {
				t.Fatal(err)
			}
			for path, mode := range map[string]os.FileMode{m2: tc.m2Mode, home: tc.homeMode} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { _ = os.Chmod(m2, 0o700) })

			_ = runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture"))
			report := lastJavaReport(t, reporter, 1)
			wantApplied := ""
			if tc.wantState == StateCompliant {
				wantApplied = "sha256:H"
			}
			if report.State != tc.wantState || report.AppliedHash != wantApplied {
				t.Fatalf("report = %s applied %q, want %s %q", report.State, report.AppliedHash, tc.wantState, wantApplied)
			}
			for path, want := range map[string]os.FileMode{m2: tc.m2Mode, home: tc.homeMode} {
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
					t.Fatalf("%s mode changed: %v %v", path, info, err)
				}
			}
			info, err := os.Stat(filepath.Join(m2, "settings.xml"))
			if tc.wantState == StateCompliant && (err != nil || info.Mode().Perm() != 0o600) {
				t.Fatalf("settings.xml = %v %v, want mode 0600", info, err)
			}
			if tc.wantState == StateWriteFailed && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused run wrote settings.xml: %v", err)
			}
			if residue := mavenResidue(t, home); len(residue) != 0 {
				t.Fatalf("residue = %v", residue)
			}
		})
	}
}

func TestJavaCoordinator_NoTargetUserIsPolicyNotApplied(t *testing.T) {
	c, reporter, _, _ := newJavaTestCoordinator(t)
	mock := executor.NewMock()
	mock.SetLoggedInUserError(errors.New("no console user"))
	c.Exec = mock
	if err := runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture")); err == nil {
		t.Fatal("missing target user returned no error")
	}
	if report := lastJavaReport(t, reporter, 1); report.State != StatePolicyNotApplied || report.Observed != nil {
		t.Fatalf("report = %s observed %s", report.State, report.Observed)
	}
}

func TestJavaCoordinator_LockBusyLeavesBytes(t *testing.T) {
	if !stateLockSupported {
		t.Skip("no file locking")
	}
	c, reporter, home, _ := newJavaTestCoordinator(t)
	seed := seedMavenSettings(t, home, "insert-unrelated-entries.xml")
	lockPath := filepath.Join(home, ".m2", ".stepsecurity-java-maven.lock")
	held, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if ok, err := tryLockHandle(held); !ok || err != nil {
		t.Fatalf("hold lock: %v %v", ok, err)
	}
	defer unlockHandle(held)
	previous := stateLockWait
	stateLockWait = 50 * time.Millisecond
	t.Cleanup(func() { stateLockWait = previous })

	if err := runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture")); err == nil {
		t.Fatal("busy lock returned no error")
	}
	if report := lastJavaReport(t, reporter, 1); report.State != StateWriteFailed || report.AppliedHash != "" {
		t.Fatalf("report = %s applied %q", report.State, report.AppliedHash)
	}
	if got := mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")); !bytes.Equal(got, seed) {
		t.Fatal("busy lock still changed settings.xml")
	}
}

func TestJavaCoordinator_StatePersistFailureRestoresFile(t *testing.T) {
	c, reporter, home, _ := newJavaTestCoordinator(t)
	seed := seedMavenSettings(t, home, "insert-unrelated-entries.xml")
	c.writeState = func(string, string, AppliedTargetState) error { return errors.New("state store full") }
	if err := runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture")); err == nil {
		t.Fatal("state failure returned no error")
	}
	if report := lastJavaReport(t, reporter, 1); report.State != StateWriteFailed || report.AppliedHash != "" {
		t.Fatalf("report = %s applied %q", report.State, report.AppliedHash)
	}
	if got := mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")); !bytes.Equal(got, seed) {
		t.Fatalf("rollback left:\n%s", got)
	}
}

func TestJavaCoordinator_ReporterErrorIsReturned(t *testing.T) {
	c, _, _, _ := newJavaTestCoordinator(t)
	failure := errors.New("backend unavailable")
	c.Reporter = &fakeReporter{err: failure}
	if err := runJava(c, javaTestPolicy(t, "sha256:H", enforcementDMG, "fixture")); !errors.Is(err, failure) {
		t.Fatalf("error = %v, want the reporter failure", err)
	}
}

func TestJavaCoordinator_Clear(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		staleTemp bool
		wantErr   bool
		wantLock  bool
		wantOut   string // "" = unchanged
	}{
		{name: "absent ~/.m2 creates nothing"},
		{name: "foreign content in the pair is refused", input: "refuse-span-content.xml", wantErr: true},
		{name: "both lanes are refused", input: "refuse-both-lanes.xml", wantErr: true},
		{name: "MDM pair is left alone", input: "audit-mdm-converged.xml"},
		{name: "malformed DMG markers keep state", input: "uninstall-malformed-markers.xml", wantErr: true},
		{name: "DMG pair and stale temp are removed", input: "uninstall-dmg-pair.xml", staleTemp: true, wantLock: true, wantOut: "uninstall-dmg-pair.out.xml"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, reporter, home, _ := newJavaTestCoordinator(t)
			if err := WriteAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget, AppliedTargetState{AppliedHash: "sha256:H"}); err != nil {
				t.Fatal(err)
			}
			var seed []byte
			if tc.input != "" {
				seed = seedMavenSettings(t, home, tc.input)
			}
			temp := filepath.Join(home, ".m2", "settings.xml.dmg-tmp-0123456789abcdef")
			if tc.staleTemp {
				if err := os.WriteFile(temp, []byte("fixture::dev:TESTSERIAL"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			err := runJava(c, javaClearPolicy())
			if (err != nil) != tc.wantErr {
				t.Fatalf("clear error = %v, wantErr %v", err, tc.wantErr)
			}
			if len(reporter.reports) != 0 {
				t.Fatalf("clear sent %d reports", len(reporter.reports))
			}
			if _, kept := ReadAppliedState(CategoryPackageConfig, JavaMavenOwnershipTarget); kept != tc.wantErr {
				t.Fatalf("state kept = %v, want %v", kept, tc.wantErr)
			}
			if seed == nil {
				if _, err := os.Stat(filepath.Join(home, ".m2")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("clear created ~/.m2: %v", err)
				}
				return
			}
			want := seed
			if tc.wantOut != "" {
				want = mustReadFile(t, filepath.Join("testdata", "maven-settings", tc.wantOut))
			}
			if got := mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")); !bytes.Equal(got, want) {
				t.Fatalf("settings.xml after clear:\n%s", got)
			}
			if _, err := os.Stat(filepath.Join(home, ".m2", ".stepsecurity-java-maven.lock")); (err == nil) != tc.wantLock {
				t.Fatalf("lock file present = %v, want %v", err == nil, tc.wantLock)
			}
			if residue := mavenResidue(t, home); len(residue) != 0 {
				t.Fatalf("clear left %v", residue)
			}
		})
	}
}
