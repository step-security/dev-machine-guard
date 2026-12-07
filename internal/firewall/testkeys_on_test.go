//go:build selfupdate_testkeys

package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/fwpath"
)

// In a test-key build DMG_TEST_FIREWALL_UNSIGNED=1 skips the signed checksum
// and Authenticode of the bundled zip (with a warning each time); its sha256,
// the zip shape and the exe's version are still enforced. Without it nothing
// is skipped.
func TestTestKeys_UnsignedOverride(t *testing.T) {
	if !testkeysBuild {
		t.Fatal("testkeys_on.go not compiled in")
	}
	exe := exeContent("0.2.0", "42", false)
	good := func(t *testing.T) []byte { return makeZip(t, map[string][]byte{fwpath.ExeName: exe}) }
	for _, tc := range []struct {
		name  string
		env   string
		zip   func(t *testing.T) []byte
		sum   string // .sha256 beside the zip; "" = the zip's
		want  Outcome
		code  string
		warns int
	}{
		{"unsigned build accepted", "1", good, "", OutcomeInstalled, "", 2},
		{"override off", "", good, "", OutcomeFailed, CodeSignatureInvalid, 0},
		{"other value", "true", good, "", OutcomeFailed, CodeSignatureInvalid, 0},
		{"sha256 still checked", "1", good, strings.Repeat("0", 64), OutcomeFailed, CodeChecksumMismatch, 0},
		{"zip shape still checked", "1", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: exe, "extra.txt": []byte("x")})
		}, "", OutcomeFailed, CodeUnpackFailed, 1},
		{"version still checked", "1", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: []byte("not json")})
		}, "", OutcomeFailed, CodeBuildMismatch, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DMG_TEST_FIREWALL_UNSIGNED", tc.env)
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			h.sigErr, h.pubErr = errors.New("bad signature"), errors.New("not signed")
			z := tc.zip(t)
			sum := tc.sum
			if sum == "" {
				sum = sha(z)
			}
			h.bundleFiles(0, z, sum, "") // unsigned: no .sha256.sig
			if got := h.m.Reconcile(context.Background()); got != tc.want {
				t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
			}
			if tc.code == "" {
				h.wantReports()
			} else {
				h.wantReports(tc.code)
			}
			warns := 0
			for _, l := range h.logs {
				if strings.Contains(l, "WARNING: test-key build with DMG_TEST_FIREWALL_UNSIGNED=1") {
					warns++
				}
			}
			if warns != tc.warns {
				t.Errorf("%d warning lines, want %d: %q", warns, tc.warns, h.logs)
			}
			if tc.want != OutcomeInstalled && fileExists(h.m.exe()) {
				t.Error("a rejected exe was installed")
			}
		})
	}
}

// DMG_TEST_FIREWALL_DOWNLOAD=1 downloads what latest-firewall serves (with
// a warning) instead of installing the bundled zip.
func TestTestKeys_DownloadOverride(t *testing.T) {
	t.Setenv("DMG_TEST_FIREWALL_DOWNLOAD", "1")
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(0, "0.1.0", "41", false)
	h.serveExe("0.2.0", "42", false)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
	}
	if v := h.installedVersion(); v != "0.2.0 (42)" || h.api.assetHits() == 0 {
		t.Errorf("installed %q with %d downloads, want the served 0.2.0", v, h.api.assetHits())
	}
	found := false
	for _, l := range h.logs {
		found = found || strings.Contains(l, "WARNING: test-key build with DMG_TEST_FIREWALL_DOWNLOAD=1")
	}
	if !found {
		t.Error("no warning for the download override")
	}
}
