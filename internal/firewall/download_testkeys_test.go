//go:build selfupdate_testkeys

package firewall

// The latest-firewall download path exists only in test-key builds
// (DMG_TEST_FIREWALL_DOWNLOAD=1); release builds install the bundled zip.

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/fwpath"
)

func downloadMode(t *testing.T) {
	t.Helper()
	t.Setenv("DMG_TEST_FIREWALL_DOWNLOAD", "1")
}

func TestReconcile_FreshInstallInt(t *testing.T) {
	downloadMode(t)
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	// A prerelease: the tag carries -rc.5, the exe reports the plain version.
	h.serve("0.2.0-rc.5", "42", makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)}), testSigned)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
	}
	if v := h.installedVersion(); v != "0.2.0 (42)" {
		t.Errorf("installed %q", v)
	}
	if !h.svc.running || !strings.Contains(h.svc.binPath, "--config") || !strings.Contains(h.svc.binPath, h.m.ConfigPath) {
		t.Errorf("service %+v", h.svc)
	}
	q := h.api.requests[0].Query()
	for k, want := range map[string]string{"os": "windows", "arch": "amd64", "format": "zip", "device_id": testDevice} {
		if q.Get(k) != want {
			t.Errorf("latest-firewall %s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Has("lag_behind") {
		t.Error("lag_behind sent without an override")
	}
	if len(h.verified) != 1 || !strings.HasSuffix(h.verified[0], "|"+h.m.SelfExe) {
		t.Errorf("Authenticode checks %v, want one against the agent", h.verified)
	}
	// GitHub first (download_url), and it served nothing, so packages_url.
	if got := h.api.hosts[1]; got != "github.com" {
		t.Errorf("first download from %q, want github.com", got)
	}
	if got := h.api.hosts[2]; got != "packages.example.com" {
		t.Errorf("fallback download from %q", got)
	}
	h.wantReports()
	h.wantNoStaging()

	// The next tick finds it up to date and downloads nothing.
	hits := h.api.assetHits()
	if got := h.m.Reconcile(context.Background()); got != OutcomeUpToDate {
		t.Fatalf("second Reconcile = %s", got)
	}
	if h.api.assetHits() != hits {
		t.Error("an up-to-date firewall was downloaded again")
	}
}

func TestReconcile_GitHubDownloadPreferred(t *testing.T) {
	downloadMode(t)
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.serveExe("0.2.0", "42", false)
	// Serve the zip at the GitHub path too.
	for p, b := range h.api.files {
		h.api.files["/o/r/releases/download/v0.2.0-win/"+filepath.Base(p)] = b
	}
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}
	if len(h.api.hosts) != 2 || h.api.hosts[1] != "github.com" {
		t.Fatalf("hosts %v: want one GitHub download", h.api.hosts)
	}
}

func TestReconcile_DownloadFailedWithoutPackagesURL(t *testing.T) {
	downloadMode(t)
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.serveExe("0.2.0", "42", false)
	inner := h.api.latest
	h.api.latest = func() (int, any) {
		_, r := inner()
		delete(r.(map[string]any), "packages_url")
		return 200, r
	}
	if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
		t.Fatalf("Reconcile = %s", got)
	}
	h.wantReports(CodeDownloadFailed)
	h.wantNoStaging()
}

func TestReconcile_InvalidResponse(t *testing.T) {
	downloadMode(t)
	good := func() map[string]any {
		return map[string]any{
			"action": "install", "version": "0.2.0", "build": "42", "checksum": strings.Repeat("a", 64),
			"format": "zip", "arch": "amd64", "asset": "StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip",
			"packages_path": "on-device-firewall/win/0.2.0/StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip",
		}
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"bad version", func(r map[string]any) { r["version"] = "0.2" }},
		{"bad build", func(r map[string]any) { r["build"] = "4x" }},
		{"bad checksum", func(r map[string]any) { r["checksum"] = "ABC" }},
		{"format", func(r map[string]any) { r["format"] = "msi" }},
		{"arch", func(r map[string]any) { r["arch"] = "arm64" }},
		{"asset", func(r map[string]any) { r["asset"] = "../evil.zip" }},
		{"packages_path traversal", func(r map[string]any) {
			r["packages_path"] = "on-device-firewall/win/../StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip"
		}},
		{"packages_path other asset", func(r map[string]any) { r["packages_path"] = "on-device-firewall/win/0.2.0/other.zip" }},
		{"packages_url http", func(r map[string]any) {
			r["packages_url"] = "http://packages.example.com/" + r["packages_path"].(string)
		}},
		{"packages_url other asset", func(r map[string]any) {
			r["packages_url"] = "https://packages.example.com/on-device-firewall/win/0.2.0/other.zip"
		}},
		{"packages_url credentials", func(r map[string]any) {
			r["packages_url"] = "https://u:p@packages.example.com/" + r["packages_path"].(string)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			r := good()
			tc.edit(r)
			h.api.latest = func() (int, any) { return 200, r }
			if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
				t.Fatalf("Reconcile = %s", got)
			}
			h.wantReports(CodeResponseInvalid)
		})
	}
}

func TestReconcile_NumericBuildAndDefaults(t *testing.T) {
	downloadMode(t)
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	z := makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)})
	h.api.files["/on-device-firewall/win/0.2.0/StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip"] = z
	h.api.files["/o/r/0.2.0/StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip"] = z
	// An older server: a numeric build and no asset, packages_path or packages_url.
	h.api.latest = func() (int, any) {
		return 200, map[string]any{"action": "install", "version": "0.2.0", "build": 42, "checksum": sha(z),
			"signed_checksum": testSigned, "download_url": "https://github.com/o/r/0.2.0/StepSecurityOnDeviceFirewall-0.2.0-42-amd64.zip"}
	}
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
	}
}

// Every release is verified, whatever API it comes from: the signed checksum
// (a missing one fails) before the download, Authenticode before the exe runs.
func TestReconcile_AlwaysVerified(t *testing.T) {
	downloadMode(t)
	for _, tc := range []struct {
		name   string
		signed string
		sigErr error
		pubErr error
		want   Outcome
		code   string
	}{
		{"no signed checksum", "", nil, nil, OutcomeFailed, CodeResponseInvalid},
		{"undecodable signature", "%%%", nil, nil, OutcomeFailed, CodeSignatureDecodeFailed},
		{"bad signature", testSigned, errors.New("bad"), nil, OutcomeFailed, CodeSignatureInvalid},
		{"wrong publisher", testSigned, nil, errors.New("signed by someone else"), OutcomeFailed, CodeAuthenticodeFailed},
		{"verified", testSigned, nil, nil, OutcomeInstalled, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			h.sigErr, h.pubErr = tc.sigErr, tc.pubErr
			z := makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)})
			h.serve("0.2.0", "42", z, tc.signed)
			if got := h.m.Reconcile(context.Background()); got != tc.want {
				t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
			}
			if tc.code != "" {
				h.wantReports(tc.code)
			} else {
				h.wantReports()
				if len(h.verified) != 1 || !strings.HasSuffix(h.verified[0], "|"+h.m.SelfExe) {
					t.Errorf("Authenticode checks %v", h.verified)
				}
			}
			if tc.code == CodeSignatureInvalid || tc.code == CodeResponseInvalid || tc.code == CodeSignatureDecodeFailed {
				if h.api.assetHits() != 0 {
					t.Error("downloaded before the signature was verified")
				}
			}
			h.wantNoStaging()
		})
	}
}

// The real releasesig check is what runs by default: a signature that is
// not the release key's is rejected.
func TestReconcile_RealSignatureCheck(t *testing.T) {
	downloadMode(t)
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.m.verifyChecksum = nil
	h.serve("0.2.0", "42", makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)}),
		base64.StdEncoding.EncodeToString([]byte("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n")))
	if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
		t.Fatalf("Reconcile = %s", got)
	}
	h.wantReports(CodeSignatureInvalid)
}

func TestReconcile_PackageChecks(t *testing.T) {
	downloadMode(t)
	exe := exeContent("0.2.0", "42", false)
	for _, tc := range []struct {
		name string
		zip  func(t *testing.T) []byte
		sum  string // served checksum; "" = the zip's
		code string
	}{
		{"checksum mismatch", func(t *testing.T) []byte { return makeZip(t, map[string][]byte{fwpath.ExeName: exe}) }, strings.Repeat("0", 64), CodeChecksumMismatch},
		{"extra entry", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: exe, "readme.txt": []byte("x")})
		}, "", CodeUnpackFailed},
		{"in a folder", func(t *testing.T) []byte { return makeZip(t, map[string][]byte{"bin/" + fwpath.ExeName: exe}) }, "", CodeUnpackFailed},
		{"other name", func(t *testing.T) []byte { return makeZip(t, map[string][]byte{"evil.exe": exe}) }, "", CodeUnpackFailed},
		{"not a zip", func(*testing.T) []byte { return []byte("nope") }, "", CodeUnpackFailed},
		{"build mismatch", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "41", false)})
		}, "", CodeBuildMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			z := tc.zip(t)
			h.serve("0.2.0", "42", z, testSigned)
			if tc.sum != "" {
				inner := h.api.latest
				h.api.latest = func() (int, any) {
					_, r := inner()
					r.(map[string]any)["checksum"] = tc.sum
					return 200, r
				}
			}
			if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
				t.Fatalf("Reconcile = %s", got)
			}
			h.wantReports(tc.code)
			if fileExists(h.m.exe()) {
				t.Error("an unverified exe was installed")
			}
			h.wantNoStaging()
		})
	}
}
