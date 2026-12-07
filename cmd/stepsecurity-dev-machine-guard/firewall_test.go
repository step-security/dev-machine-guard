package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/firewall"
	"github.com/step-security/dev-machine-guard/internal/fwpath"
	"github.com/step-security/dev-machine-guard/internal/updatestate"
)

// firewallStepEnv sets up an MSI layout with a machine config, as the
// SYSTEM update tick sees it, with the API at a server that counts requests.
func firewallStepEnv(t *testing.T) (updatestate.Layout, *atomic.Int32, *logSink) {
	t.Helper()
	if _, err := os.Stat(fwpath.Dir()); err == nil {
		t.Skipf("an on-device firewall is installed on this machine (%s)", fwpath.Dir())
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	saved := []any{config.APIEndpoint, config.InstallOnDeviceFirewall}
	config.APIEndpoint, config.InstallOnDeviceFirewall = srv.URL, nil
	t.Cleanup(func() {
		config.APIEndpoint = saved[0].(string)
		config.InstallOnDeviceFirewall = saved[1].(*bool)
	})
	restore := isLocalSystem
	isLocalSystem = func() bool { return true }
	t.Cleanup(func() { isLocalSystem = restore })
	l := updatestate.Layout{InstallRoot: t.TempDir(), DataRoot: t.TempDir()}
	if err := os.MkdirAll(l.StateDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.DataRoot, "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return l, &hits, &logSink{}
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *logSink) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// With the firewall off and nothing of it on disk, the tick's firewall step
// does nothing: no request, no report, nothing written.
func TestFirewallStepNoOpWhenOff(t *testing.T) {
	l, hits, log := firewallStepEnv(t)
	runFirewallStep(time.Now(), l, filepath.Join(l.InstallRoot, "agent.exe"), http.DefaultClient,
		func() string { return "dev-1" }, nil, log.logf)
	if n := hits.Load(); n != 0 {
		t.Errorf("%d API requests", n)
	}
	entries, _ := os.ReadDir(l.StateDir())
	if len(entries) != 0 {
		t.Errorf("state\\ written: %v", entries)
	}
	if strings.Contains(log.String(), "unhandled") {
		t.Errorf("log: %s", log)
	}
}

// A panic anywhere in the firewall step, even one raised again inside the
// firewall package's own recovery (here: the device id resolution its
// reports call), stops at runFirewallStep: the step returns normally, so
// runSelfUpdate returns the agent update's exit code unchanged.
func TestFirewallStepPanicNeverEscapes(t *testing.T) {
	l, _, log := firewallStepEnv(t)
	panicky := func() string { panic("device id probe exploded") }
	faults := []firewall.StageFault{{Code: firewall.CodeDownloadFailed, Msg: "no source served the zip"}}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic escaped the firewall step: %v", r)
			}
		}()
		runFirewallStep(time.Now(), l, filepath.Join(l.InstallRoot, "agent.exe"), http.DefaultClient, panicky, faults, log.logf)
	}()
	if !strings.Contains(log.String(), "unhandled error in the on-device firewall (update tick: device id probe exploded)") {
		t.Errorf("panic not logged: %s", log)
	}
}

func TestFirewallGuard(t *testing.T) {
	run := func(body func(), report func(context.Context, string) error) (logs string) {
		log := &logSink{}
		func() {
			defer firewallGuard("test", log.logf, report)
			body()
		}()
		return log.String()
	}
	var reported []string
	report := func(_ context.Context, msg string) error { reported = append(reported, msg); return nil }

	if logs := run(func() {}, report); logs != "" || len(reported) != 0 {
		t.Fatalf("no panic: logs %q, reports %v", logs, reported)
	}
	logs := run(func() { panic("boom") }, report)
	if !strings.Contains(logs, "test: boom") || len(reported) != 1 || reported[0] != firewall.CodeUnhandledError+": test: boom" {
		t.Fatalf("logs %q, reports %v", logs, reported)
	}
	// A failing or panicking report, and a nil one, are swallowed too.
	if logs := run(func() { panic("boom") }, func(context.Context, string) error { return errors.New("offline") }); !strings.Contains(logs, "not reported: offline") {
		t.Errorf("logs %q", logs)
	}
	run(func() { panic("boom") }, func(context.Context, string) error { panic("again") })
	run(func() { panic("boom") }, nil)
}

// configure --install-on-device-firewall=true (what the MSI's
// INSTALLONDEVICEFIREWALL=1 runs) is dropped, with a message, on an MSI
// install that has no firewall zip to install; false, an install with the
// zip, and a non-MSI install are left alone.
func TestDropFirewallWithoutBundle(t *testing.T) {
	seedWith := func(t *testing.T, zip bool) updatestate.Layout {
		l := updatestate.Layout{InstallRoot: t.TempDir(), DataRoot: t.TempDir()}
		seed := l.SeedDir(updatestate.Version{Major: 1, Minor: 20})
		if err := os.MkdirAll(seed, 0o755); err != nil {
			t.Fatal(err)
		}
		files := []string{updatestate.AgentFile, updatestate.LauncherFile, updatestate.LinuxFile}
		if zip {
			files = append(files, updatestate.FirewallZipFile)
		}
		for _, f := range files {
			if err := os.WriteFile(filepath.Join(seed, f), []byte(f), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return l
	}
	for _, tc := range []struct {
		name     string
		layout   func(t *testing.T) (updatestate.Layout, error)
		value    any
		wantDrop bool
	}{
		{"no zip, true", func(t *testing.T) (updatestate.Layout, error) { return seedWith(t, false), nil }, true, true},
		{"no zip, false", func(t *testing.T) (updatestate.Layout, error) { return seedWith(t, false), nil }, false, false},
		{"zip, true", func(t *testing.T) (updatestate.Layout, error) { return seedWith(t, true), nil }, true, false},
		{"not an MSI install", func(*testing.T) (updatestate.Layout, error) {
			return updatestate.Layout{}, errors.New("no bootstrap")
		}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := tc.layout(t)
			saved := msiLayout
			msiLayout = func() (updatestate.Layout, error) { return l, err }
			t.Cleanup(func() { msiLayout = saved })
			values := map[string]any{"install_on_device_firewall": tc.value, "auto_update": true}
			var out strings.Builder
			if got := dropFirewallWithoutBundle(values, &out); got != tc.wantDrop {
				t.Fatalf("dropped = %v, want %v", got, tc.wantDrop)
			}
			_, kept := values["install_on_device_firewall"]
			if kept == tc.wantDrop || values["auto_update"] != true {
				t.Errorf("values %v", values)
			}
			if tc.wantDrop != strings.Contains(out.String(), "This MSI does not include the on-device firewall") {
				t.Errorf("message %q", out.String())
			}
		})
	}
}
