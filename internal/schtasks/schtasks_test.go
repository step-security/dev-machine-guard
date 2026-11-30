package schtasks

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

func newTestLogger() *progress.Logger {
	return progress.NewLogger(progress.LevelInfo)
}

func TestIsConfigured_True(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("", "", 0, "schtasks", "/query", "/tn", taskName)

	got := isConfigured(context.Background(), mock)
	if !got {
		t.Error("expected isConfigured to return true when task exists")
	}
}

func TestIsConfigured_False(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("", "ERROR: The system cannot find the path specified.", 1, "schtasks", "/query", "/tn", taskName)

	got := isConfigured(context.Background(), mock)
	if got {
		t.Error("expected isConfigured to return false when task does not exist")
	}
}

func TestUninstall_Configured(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("", "", 0, "schtasks", "/query", "/tn", taskName)
	mock.SetCommand("SUCCESS: The scheduled task was successfully deleted.", "", 0, "schtasks", "/delete", "/tn", taskName, "/f")

	err := Uninstall(mock, newTestLogger())
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestUninstall_NotConfigured(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("", "ERROR: The system cannot find the path specified.", 1, "schtasks", "/query", "/tn", taskName)

	err := Uninstall(mock, newTestLogger())
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestInstall_CreateFails(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetHomeDir(`C:\Users\testuser`)
	// Task doesn't exist
	mock.SetCommand("", "ERROR: The system cannot find the path specified.", 1, "schtasks", "/query", "/tn", taskName)

	// Note: Install calls os.Executable() and os.MkdirAll() which we can't mock,
	// but the schtasks /create will fail because we haven't stubbed it.
	err := Install(mock, newTestLogger(), 4*time.Hour)
	if err == nil {
		t.Fatal("expected error when schtasks /create is not stubbed")
	}
}

func TestResolveLogDir_NonAdmin(t *testing.T) {
	// paths.Home() is the primary source post-refactor. Drive it via
	// STEPSECURITY_HOME so the test exercises the same code path that
	// the launchd/systemd installers feed.
	t.Setenv("STEPSECURITY_HOME", `C:\Users\testuser\.stepsecurity`)

	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetIsRoot(false)
	mock.SetHomeDir(`C:\Users\testuser`)

	dir := resolveLogDir(mock)
	expected := `C:\Users\testuser\.stepsecurity`
	if dir != expected {
		t.Errorf("expected %s, got %s", expected, dir)
	}
}

func TestResolveLogDir_Admin(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetIsRoot(true)

	dir := resolveLogDir(mock)
	expected := `C:\ProgramData\StepSecurity`
	if dir != expected {
		t.Errorf("expected %s, got %s", expected, dir)
	}
}

// hourlySchedule mirrors what Install passes for the periodic task.
func hourlySchedule(hours int) []string {
	return []string{"/sc", "HOURLY", "/mo", strconv.Itoa(hours)}
}

func TestBuildCreateArgs_CustomFrequency(t *testing.T) {
	args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\logs`, hourlySchedule(6), false)

	// Find the /mo argument and check its value
	foundMo := false
	for i, a := range args {
		if a == "/mo" && i+1 < len(args) {
			foundMo = true
			if args[i+1] != "6" {
				t.Errorf("expected /mo 6, got /mo %s", args[i+1])
			}
		}
	}
	if !foundMo {
		t.Error("expected /mo argument in schtasks create args")
	}
}

func TestBuildCreateArgs_Admin(t *testing.T) {
	args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\ProgramData\StepSecurity`, hourlySchedule(4), true)

	foundRU := false
	for i, a := range args {
		if a == "/ru" && i+1 < len(args) {
			foundRU = true
			if args[i+1] != "INTERACTIVE" {
				t.Errorf("expected /ru INTERACTIVE, got /ru %s", args[i+1])
			}
		}
	}
	if !foundRU {
		t.Error("expected /ru INTERACTIVE for admin install")
	}
}

func TestBuildCreateArgs_NonAdmin(t *testing.T) {
	args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\logs`, hourlySchedule(4), false)

	for _, a := range args {
		if a == "/ru" {
			t.Error("expected no /ru argument for non-admin install")
		}
	}
}

// The companion at-logon task uses /sc ONLOGON (no /mo) under its own name —
// this is the Windows "run on load" trigger.
func TestBuildCreateArgs_LogonTask(t *testing.T) {
	args := buildCreateArgs(logonTaskName, `C:\agent.exe`, `C:\logs`, []string{"/sc", "ONLOGON"}, false)

	if !argPairPresent(args, "/tn", logonTaskName) {
		t.Errorf("expected /tn %q in logon task args: %v", logonTaskName, args)
	}
	if !argPairPresent(args, "/sc", "ONLOGON") {
		t.Errorf("expected /sc ONLOGON in logon task args: %v", args)
	}
	for _, a := range args {
		if a == "/mo" {
			t.Errorf("logon (ONLOGON) task must not carry /mo: %v", args)
		}
	}
}

// trArg returns the value of the /tr argument (the task command).
func trArg(t *testing.T, args []string) string {
	t.Helper()
	for i, a := range args {
		if a == "/tr" && i+1 < len(args) {
			return args[i+1]
		}
	}
	t.Fatal("no /tr argument found")
	return ""
}

// argPairPresent reports whether flag is immediately followed by value.
func argPairPresent(args []string, flag, value string) bool {
	for i, a := range args {
		if a == flag && i+1 < len(args) && args[i+1] == value {
			return true
		}
	}
	return false
}

// When the launcher binary is co-installed (MSI layout) it must be
// preferred over the agent so the scheduled task fires through the
// GUI-subsystem wrapper.
//
// Paths use forward slashes so the test is portable: filepath.{Dir,Join}
// in resolveTaskBinary follow the host OS separator. The Windows
// production path looks like C:\Program Files\StepSecurity\... — same
// logic, just darwin-incompatible to assert against directly.
func TestResolveTaskBinary_LauncherPresent(t *testing.T) {
	mock := executor.NewMock()
	agent := "/install/dir/stepsecurity-dev-machine-guard.exe"
	launcher := "/install/dir/stepsecurity-dev-machine-guard-task.exe"
	mock.SetFile(launcher, []byte{})

	if got := resolveTaskBinary(mock, agent); got != launcher {
		t.Errorf("want launcher %q, got %q", launcher, got)
	}
}

// Ad-hoc deploys may ship only the agent .exe. The task must still
// register correctly against the agent in that case.
func TestResolveTaskBinary_NoLauncher(t *testing.T) {
	mock := executor.NewMock()
	agent := "/install/dir/stepsecurity-dev-machine-guard.exe"

	if got := resolveTaskBinary(mock, agent); got != agent {
		t.Errorf("want agent fallback %q, got %q", agent, got)
	}
}

func TestRunNow_Success(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("SUCCESS: Attempted to run the scheduled task.", "", 0, "schtasks", "/run", "/tn", taskName)

	if err := RunNow(mock, newTestLogger()); err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestRunNow_NonZeroExit(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("", "ERROR: The system cannot find the path specified.", 1, "schtasks", "/run", "/tn", taskName)

	err := RunNow(mock, newTestLogger())
	if err == nil {
		t.Fatal("expected error when schtasks /run exits non-zero")
	}
	if !strings.Contains(err.Error(), "exit code 1") {
		t.Errorf("expected exit code in error, got %v", err)
	}
}

// RunUpdateNow fires the SYSTEM update task (MSI installs with the firewall).
func TestRunUpdateNow(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("SUCCESS", "", 0, "schtasks", "/run", "/tn", updateTaskName)
	if err := RunUpdateNow(mock, newTestLogger()); err != nil {
		t.Fatalf("RunUpdateNow: %v", err)
	}
	mock.SetCommand("", "ERROR: The system cannot find the file specified.", 1, "schtasks", "/run", "/tn", updateTaskName)
	if err := RunUpdateNow(mock, newTestLogger()); err == nil || !strings.Contains(err.Error(), "exit code 1") {
		t.Fatalf("non-zero exit: %v", err)
	}
}

// The task action must invoke the binary directly. A `cmd /c` wrapper
// (the pre-fix form) spawns a console window every time Task Scheduler
// fires the task under an interactive user session.
func TestBuildCreateArgs_TaskCommandFormat(t *testing.T) {
	args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\ProgramData\StepSecurity`, hourlySchedule(4), true)

	taskCmd := trArg(t, args)

	if strings.Contains(strings.ToLower(taskCmd), "cmd /c") || strings.Contains(strings.ToLower(taskCmd), "cmd.exe") {
		t.Errorf("task command must not wrap binary in cmd: %q", taskCmd)
	}
	if !strings.Contains(taskCmd, "send-telemetry") {
		t.Errorf("task command missing send-telemetry: %q", taskCmd)
	}
	if !strings.Contains(taskCmd, `--install-dir="C:\ProgramData\StepSecurity"`) {
		t.Errorf("task command missing --install-dir flag: %q", taskCmd)
	}
	if !strings.HasPrefix(taskCmd, `"C:\agent.exe"`) {
		t.Errorf("task command must start with quoted binary path: %q", taskCmd)
	}
	if strings.Contains(taskCmd, ">>") || strings.Contains(taskCmd, "STEPSECURITY_HOME=") {
		t.Errorf("task command must not redirect output or set env vars: %q", taskCmd)
	}
}

// schtasks /create can't set battery/missed-run settings from the command
// line, so Install re-imports the task XML with them flipped. These exercise
// the pure patch/encode helpers (the schtasks round-trip itself needs Windows).
func TestPatchBatterySettings_FlipsPresentValues(t *testing.T) {
	xml := "<Task><Settings>" +
		"<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>" +
		"<StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>" +
		"<StartWhenAvailable>false</StartWhenAvailable>" +
		"<Enabled>true</Enabled></Settings></Task>"
	out, changed := patchBatterySettings(xml, "PT4H30M", false)
	if !changed {
		t.Fatal("expected changed=true")
	}
	for _, want := range []string{
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<StartWhenAvailable>true</StartWhenAvailable>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("patched XML missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<StartWhenAvailable>false</StartWhenAvailable>") {
		t.Error("StartWhenAvailable should have flipped to true")
	}
}

func TestPatchBatterySettings_InjectsMissing(t *testing.T) {
	xml := "<Task><Settings><Enabled>true</Enabled></Settings></Task>"
	out, changed := patchBatterySettings(xml, "PT4H30M", false)
	if !changed {
		t.Fatal("expected changed=true (settings injected)")
	}
	for _, want := range []string{
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
		"<StartWhenAvailable>true</StartWhenAvailable>",
		"</Settings>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("injected XML missing %q:\n%s", want, out)
		}
	}
}

func TestPatchBatterySettings_NoopWhenAlreadyDesired(t *testing.T) {
	xml := "<Task><Settings>" +
		"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
		"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" +
		"<StartWhenAvailable>true</StartWhenAvailable>" +
		"<ExecutionTimeLimit>PT4H30M</ExecutionTimeLimit>" +
		"<RestartOnFailure><Interval>PT15M</Interval><Count>3</Count></RestartOnFailure>" +
		"</Settings></Task>"
	if _, changed := patchBatterySettings(xml, "PT4H30M", false); changed {
		t.Error("expected changed=false when settings already desired")
	}
}

func TestPatchBatterySettings_AddsRetryOnFailure(t *testing.T) {
	xml := "<Task><Settings>" +
		"<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>" +
		"<StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>" +
		"<StartWhenAvailable>false</StartWhenAvailable>" +
		"</Settings></Task>"
	out, changed := patchBatterySettings(xml, "PT4H30M", false)
	if !changed {
		t.Fatal("expected changed=true")
	}
	if !strings.Contains(out, "<RestartOnFailure><Interval>PT15M</Interval><Count>3</Count></RestartOnFailure>") {
		t.Errorf("expected RestartOnFailure block (15m / 3):\n%s", out)
	}
	// Must land inside <Settings>, not after it.
	if strings.Index(out, "<RestartOnFailure>") > strings.Index(out, "</Settings>") {
		t.Errorf("RestartOnFailure must be inside <Settings>:\n%s", out)
	}
}

func TestSetRestartOnFailure_ReplacesExisting(t *testing.T) {
	xml := "<Settings><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>"
	out := setRestartOnFailure(xml, "PT15M", 3)
	if !strings.Contains(out, "<Interval>PT15M</Interval>") {
		t.Errorf("expected interval replaced to PT15M:\n%s", out)
	}
	if strings.Contains(out, "PT1M") {
		t.Error("old PT1M interval should be gone")
	}
	if n := strings.Count(out, "<RestartOnFailure>"); n != 1 {
		t.Errorf("expected exactly one RestartOnFailure block, got %d:\n%s", n, out)
	}
}

func TestTaskXMLEncodeDecode_RoundTrip(t *testing.T) {
	orig := `<?xml version="1.0"?><Task><Settings><Enabled>true</Enabled></Settings></Task>`
	encoded := encodeTaskXMLUTF16(orig)
	if len(encoded) < 2 || encoded[0] != 0xFF || encoded[1] != 0xFE {
		t.Fatal("encoded output must start with a UTF-16LE BOM")
	}
	if got := decodeTaskXML(string(encoded)); got != orig {
		t.Errorf("round-trip mismatch:\n got %q\nwant %q", got, orig)
	}
}

// TestDecodeTaskXML_Paths exercises every branch of decodeTaskXML.
func TestDecodeTaskXML_Paths(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		// BOM 0xFF 0xFE, then "AB" as little-endian 16-bit units (low byte, high byte).
		{"utf16le BOM", []byte{0xFF, 0xFE, 'A', 0x00, 'B', 0x00}, "AB"},
		// BOM 0xEF 0xBB 0xBF stripped; remainder already UTF-8.
		{"utf8 BOM", []byte{0xEF, 0xBB, 0xBF, 'A', 'B'}, "AB"},
		{"no BOM (plain UTF-8/ASCII)", []byte("<Task/>"), "<Task/>"},
		{"utf16le no BOM", []byte{'<', 0x00, 'T', 0x00, '/', 0x00, '>', 0x00}, "<T/>"},
		{"empty", []byte{}, ""},
		// Stray trailing byte after the BOM (odd-length body) must not panic;
		// the orphan byte is dropped, "A" survives.
		{"odd-length utf16le body", []byte{0xFF, 0xFE, 'A', 0x00, 'B'}, "A"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := decodeTaskXML(string(c.in)); got != c.want {
				t.Errorf("decodeTaskXML(% x) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// scheduleFor must keep sub-24h intervals on the unchanged HOURLY path and
// switch 24h+ intervals to DAILY. schtasks rejects `/sc HOURLY /mo 24`
// ("Invalid value for /MO option"), which rolled back the Coveo MSI/Intune
// install. /mo must never fall outside a schedule's valid range (HOURLY 1-23,
// DAILY 1-365).
func TestScheduleFor(t *testing.T) {
	cases := []struct {
		hours     int
		wantSched string
		wantMod   string
	}{
		{1, "HOURLY", "1"}, // floor of the HOURLY range
		{4, "HOURLY", "4"}, // built-in default frequency
		{12, "HOURLY", "12"},
		{23, "HOURLY", "23"}, // ceiling of the HOURLY range
		{24, "DAILY", "1"},   // the Coveo case: 24h must become a daily task
		{48, "DAILY", "2"},
		{72, "DAILY", "3"},
		{0, "HOURLY", "1"},       // pathological: never emit /mo 0
		{100000, "DAILY", "365"}, // pathological: clamp to the DAILY ceiling
	}
	for _, c := range cases {
		spec := scheduleFor(c.hours)
		if !argPairPresent(spec, "/sc", c.wantSched) {
			t.Errorf("scheduleFor(%d) = %v, want /sc %s", c.hours, spec, c.wantSched)
		}
		if !argPairPresent(spec, "/mo", c.wantMod) {
			t.Errorf("scheduleFor(%d) = %v, want /mo %s", c.hours, spec, c.wantMod)
		}
	}
}

// The 24h+ daily switch must reach the actual schtasks /create arguments,
// and must not disturb the admin /ru INTERACTIVE binding.
func TestBuildCreateArgs_DailyForTwentyFourHours(t *testing.T) {
	args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\ProgramData\StepSecurity`, scheduleFor(24), true)
	if !argPairPresent(args, "/sc", "DAILY") {
		t.Errorf("expected /sc DAILY for 24h: %v", args)
	}
	if !argPairPresent(args, "/mo", "1") {
		t.Errorf("expected /mo 1 for 24h: %v", args)
	}
	if !argPairPresent(args, "/ru", "INTERACTIVE") {
		t.Errorf("expected /ru INTERACTIVE preserved on daily schedule: %v", args)
	}
}

// Regression guard: sub-24h intervals must still emit the original
// /sc HOURLY /mo <hours> form untouched.
func TestBuildCreateArgs_HourlyUnchanged(t *testing.T) {
	for _, h := range []int{1, 4, 12, 23} {
		args := buildCreateArgs(taskName, `C:\agent.exe`, `C:\logs`, scheduleFor(h), false)
		if !argPairPresent(args, "/sc", "HOURLY") {
			t.Errorf("hours=%d: expected /sc HOURLY: %v", h, args)
		}
		if !argPairPresent(args, "/mo", strconv.Itoa(h)) {
			t.Errorf("hours=%d: expected /mo %d: %v", h, h, args)
		}
	}
}

// Embedding the interface makes an accidental call to bare Run fail the test.
type registrationExecutor struct {
	executor.Executor
	ctx  context.Context
	code int
	err  error
	t    *testing.T
}

func (e registrationExecutor) RunWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) (string, string, int, error) {
	e.t.Helper()
	if ctx != e.ctx {
		e.t.Error("registration probe did not forward its context")
	}
	if timeout != 3*time.Second {
		e.t.Errorf("timeout = %v, want 3s", timeout)
	}
	if got := strings.Join(append([]string{name}, args...), " "); got != "schtasks /query /tn StepSecurity Dev Machine Guard" {
		e.t.Errorf("unexpected registration command: %q", got)
	}
	return "", "", e.code, e.err
}

func TestIsTaskRegistered(t *testing.T) {
	tests := []struct {
		name string
		code int
		err  error
		want bool
	}{
		{"registered", 0, nil, true},
		{"missing", 1, nil, false},
		{"launch failure", 0, errors.New("start failed"), false},
		{"timeout", 124, context.DeadlineExceeded, false},
		{"canceled", 0, context.Canceled, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			exec := registrationExecutor{ctx: ctx, code: tc.code, err: tc.err, t: t}
			if got := IsTaskRegistered(ctx, exec); got != tc.want {
				t.Errorf("IsTaskRegistered() = %v, want %v", got, tc.want)
			}
		})
	}
}

// defaultTaskXML mirrors what schtasks /create generates: battery-restricted
// and the 72h ExecutionTimeLimit default.
const defaultTaskXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
</Task>`

func TestExecutionTimeLimit(t *testing.T) {
	cases := map[time.Duration]string{
		0:                         "PT6H",
		-time.Hour:                "PT6H",
		4 * time.Hour:             "PT4H30M",
		30 * time.Minute:          "PT1H0M",
		2*time.Hour + time.Second: "PT2H31M",
	}
	for d, want := range cases {
		if got := executionTimeLimit(d); got != want {
			t.Errorf("executionTimeLimit(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestPatchBatterySettings_ReplacesExecutionTimeLimit(t *testing.T) {
	for name, raw := range map[string]string{
		"utf8":     defaultTaskXML,
		"utf16le":  string(encodeTaskXMLUTF16(defaultTaskXML)),
		"utf8 bom": "\xEF\xBB\xBF" + defaultTaskXML,
	} {
		t.Run(name, func(t *testing.T) {
			xml := decodeTaskXML(raw)
			if bad := settingsMismatches(xml, "PT4H30M"); len(bad) != 3 {
				t.Errorf("default XML mismatches = %v, want 3", bad)
			}
			out, changed := patchBatterySettings(xml, "PT4H30M", false)
			if !changed {
				t.Fatal("expected changed=true")
			}
			if bad := settingsMismatches(out, "PT4H30M"); len(bad) != 0 {
				t.Errorf("patched XML still mismatched: %v\n%s", bad, out)
			}
			if strings.Contains(out, "PT72H") {
				t.Error("72h default should be replaced")
			}
		})
	}
}

func TestSettingsMismatches_UnrecognizedXML(t *testing.T) {
	// No </Settings>: the patcher can't inject, so verification must flag it.
	xml := "<Task><Settings/></Task>"
	out, changed := patchBatterySettings(xml, "PT4H30M", false)
	if changed {
		t.Fatal("expected no-op patch on XML without </Settings>")
	}
	if bad := settingsMismatches(out, "PT4H30M"); len(bad) != 3 {
		t.Errorf("mismatches = %v, want all 3 flagged", bad)
	}
}

// scriptedExec answers schtasks calls via fn; the re-import path is a temp
// file so it can't be stubbed by exact key on executor.Mock.
type scriptedExec struct {
	*executor.Mock
	fn func(args []string) (string, int)
}

func (s *scriptedExec) Run(_ context.Context, _ string, args ...string) (string, string, int, error) {
	out, code := s.fn(args)
	return out, "", code, nil
}

func captureStderr(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	f()
	os.Stderr = orig
	_ = w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestApplyBatterySettings_VerifiesAfterImport(t *testing.T) {
	patched, _ := patchBatterySettings(defaultTaskXML, "PT4H30M", false)
	for name, tc := range map[string]struct {
		afterImport string
		wantWarn    bool
	}{
		"applied":     {string(encodeTaskXMLUTF16(patched)), false},
		"import noop": {string(encodeTaskXMLUTF16(defaultTaskXML)), true},
	} {
		t.Run(name, func(t *testing.T) {
			imported, queries := false, 0
			ex := &scriptedExec{Mock: executor.NewMock(), fn: func(args []string) (string, int) {
				switch {
				case args[0] == "/query":
					queries++
					if imported {
						return tc.afterImport, 0
					}
					return string(encodeTaskXMLUTF16(defaultTaskXML)), 0
				case args[0] == "/create":
					imported = true
					return "", 0
				}
				return "", 1
			}}
			out := captureStderr(t, func() {
				applyBatterySettings(context.Background(), ex, newTestLogger(), taskName, "PT4H30M")
			})
			if !imported || queries != 2 {
				t.Fatalf("imported=%v queries=%d, want re-import and re-query", imported, queries)
			}
			if got := strings.Contains(out, "[warning]") && strings.Contains(out, "not applied"); got != tc.wantWarn {
				t.Errorf("warn=%v, want %v; stderr:\n%s", got, tc.wantWarn, out)
			}
		})
	}
}

func TestApplyBatterySettings_WarnsOnUnpatchableXML(t *testing.T) {
	ex := &scriptedExec{Mock: executor.NewMock(), fn: func(args []string) (string, int) {
		if args[0] == "/create" {
			t.Error("must not re-import unpatchable XML")
		}
		return "<Task><Settings/></Task>", 0
	}}
	out := captureStderr(t, func() {
		applyBatterySettings(context.Background(), ex, newTestLogger(), taskName, "PT4H30M")
	})
	if !strings.Contains(out, "[warning]") {
		t.Errorf("expected Warn, got:\n%s", out)
	}
}

func TestPerSessionScanning_OnSharedHost(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(device.SetMachineStateDirForTest(dir))
	mock := executor.NewMock()
	mock.SetGOOS(model.PlatformWindows)
	mock.SetUsername(`HOST\jdoe`)
	if perSessionScanning(mock) {
		t.Fatal("no shared-host evidence: one shared scan per tick")
	}
	if err := os.WriteFile(filepath.Join(dir, "multi-user.json"), []byte(`{"since":1,"reason":"edition"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The decision is snapshotted once per process; `install` is a new process.
	device.ResetPerSessionForTest()
	if !perSessionScanning(mock) {
		t.Fatal("a shared host must register the task with the parallel instance policy")
	}
}

// timedOnly records RunWithTimeout's deadline and fails a plain Run, which
// cannot be bounded.
type timedOnly struct {
	executor.Executor
	t       *testing.T
	timeout time.Duration
}

func (e *timedOnly) Run(context.Context, string, ...string) (string, string, int, error) {
	e.t.Error("untimed Run used: an unresponsive Task Scheduler would block the MSI's install action")
	return "", "", 1, nil
}

func (e *timedOnly) RunWithTimeout(ctx context.Context, d time.Duration, name string, args ...string) (string, string, int, error) {
	e.timeout = d
	return e.Executor.RunWithTimeout(ctx, d, name, args...)
}

// RunUpdateNow runs from the MSI's deferred install action: it must be bounded.
func TestRunUpdateNow_Bounded(t *testing.T) {
	mock := executor.NewMock()
	mock.SetGOOS("windows")
	mock.SetCommand("SUCCESS", "", 0, "schtasks", "/run", "/tn", updateTaskName)
	e := &timedOnly{Executor: mock, t: t}
	if err := RunUpdateNow(e, newTestLogger()); err != nil {
		t.Fatal(err)
	}
	if e.timeout <= 0 || e.timeout > time.Minute {
		t.Errorf("timeout %s, want a bound of at most a minute", e.timeout)
	}
}
