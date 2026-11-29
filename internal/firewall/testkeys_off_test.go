//go:build !selfupdate_testkeys

package firewall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/fwpath"
)

// A release build ignores both DMG_TEST_FIREWALL_* variables: the hooks are
// constant false, an unsigned bundle or a wrong publisher is refused, and
// nothing is ever downloaded.
func TestTestKeys_ReleaseBuildCannotSkip(t *testing.T) {
	t.Setenv("DMG_TEST_FIREWALL_UNSIGNED", "1")
	t.Setenv("DMG_TEST_FIREWALL_DOWNLOAD", "1")
	if testkeysBuild || testFirewallUnsigned() || testFirewallDownload() {
		t.Fatal("a release build can skip the firewall signature checks or download it")
	}
	for _, tc := range []struct {
		name   string
		sig    string
		pubErr error
		code   string
	}{
		{"no signed checksum", "", nil, CodeSignatureInvalid},
		{"unsigned exe", testSigned, errors.New("not signed"), CodeAuthenticodeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			h.pubErr = tc.pubErr
			z := makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)})
			h.bundleFiles(0, z, sha(z), tc.sig)
			h.serve("0.2.0", "42", z, testSigned) // a download would be possible
			if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
				t.Fatalf("Reconcile = %s", got)
			}
			h.wantReports(tc.code)
			if h.api.assetHits() != 0 {
				t.Error("a release build downloaded the firewall")
			}
			for _, l := range h.logs {
				if strings.Contains(l, "DMG_TEST_FIREWALL_") {
					t.Errorf("release build logged a test override: %q", l)
				}
			}
		})
	}
}
