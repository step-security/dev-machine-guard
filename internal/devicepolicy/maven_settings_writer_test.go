package devicepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
)

var updateMavenCorpus = flag.Bool("update", false, "rewrite the Maven settings corpus outputs")

// The Maven settings corpus is shared with the MDM export scripts: keep its
// bytes, case names and refusal codes stable.
type mavenCorpusCase struct {
	Name               string  `json:"name"`
	Input              *string `json:"input"`
	Lane               string  `json:"lane"`
	Role               string  `json:"role"`
	ExpectedOutput     string  `json:"expected_output"`
	RefusalCode        string  `json:"refusal_code"`
	ExpectedExit       *int    `json:"expected_exit"`
	ScriptExtraRefusal bool    `json:"script_extra_refusal"`
	APIKey             *string `json:"api_key"`
}

func TestMavenSettingsCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "maven-settings")
	var corpus struct {
		RegistryURL string            `json:"registry_url"`
		APIKey      string            `json:"api_key"`
		DeviceID    string            `json:"device_id"`
		OwnedID     string            `json:"owned_id"`
		Cases       []mavenCorpusCase `json:"cases"`
	}
	decoder := json.NewDecoder(bytes.NewReader(mustReadFile(t, filepath.Join(dir, "cases.json"))))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	for _, tc := range corpus.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			key := corpus.APIKey
			if tc.APIKey != nil {
				key = *tc.APIKey
			}
			policy, err := ParseJavaPolicy(javaCompiled(t, key), corpus.DeviceID)
			if tc.RefusalCode == "credential" {
				if err == nil {
					t.Fatal("policy with an unsafe api_key parsed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if policy.RegistryURL != corpus.RegistryURL {
				t.Fatalf("registry_url = %q, want %q", policy.RegistryURL, corpus.RegistryURL)
			}
			want := mavenPair{id: corpus.OwnedID, url: policy.RegistryURL, password: policy.DeviceToken()}
			var in []byte
			if tc.Input != nil {
				in = mustReadFile(t, filepath.Join(dir, *tc.Input))
			}

			var out []byte
			switch tc.Role {
			case "audit":
				refusal, exit := mavenAudit(in, tc.Input != nil, tc.Lane, want)
				if refusal != tc.RefusalCode || tc.ExpectedExit == nil || exit != *tc.ExpectedExit {
					t.Fatalf("audit = %q exit %d, want %q exit %v", refusal, exit, tc.RefusalCode, tc.ExpectedExit)
				}
				return
			case "remediate":
				if tc.Input == nil {
					in = []byte(mavenFreshSettings)
				}
				if out, err = mavenRemediate(in, tc.Lane, want); err == nil {
					again, err := mavenRemediate(out, tc.Lane, want)
					if err != nil || !bytes.Equal(again, out) {
						t.Fatalf("second remediate changed the file: %v\n%s", err, again)
					}
				}
			case "uninstall":
				out = in
				if tc.Input != nil {
					out, err = mavenUninstall(in, tc.Lane)
				}
			default:
				t.Fatalf("unknown role %q", tc.Role)
			}

			if tc.RefusalCode != "" {
				var refusal mavenRefusal
				if !errors.As(err, &refusal) || string(refusal) != tc.RefusalCode {
					t.Fatalf("error = %v, want refusal %q", err, tc.RefusalCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.ExpectedOutput)
			if *updateMavenCorpus {
				if err := os.WriteFile(path, out, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			if wantOut := mustReadFile(t, path); !bytes.Equal(out, wantOut) {
				t.Fatalf("output differs from %s:\n%s", tc.ExpectedOutput, out)
			}
		})
	}
}

// mavenAudit is the corpus's read-only role: exit 0 only when the lane's pair
// is in place and nothing is refused.
func mavenAudit(in []byte, existed bool, lane string, want mavenPair) (refusal string, exit int) {
	v := mavenView{existed: existed}
	if existed {
		if v.layout, v.refusal = configaudit.ScanMavenSettings(in); v.layout == nil {
			return v.refusal, 1
		}
		if c := mavenConflict(v.layout, lane, want.url); c != "" {
			return c, 1
		}
	}
	if v.observe(lane, want, func() (bool, error) { return true, nil }) != mavenAllMatch {
		return "", 1
	}
	return "", 0
}

func TestMavenSettingsCorpus_SizeLimit(t *testing.T) {
	pad := func(size int) []byte {
		head, tail := "<settings><!-- ", " --></settings>"
		return []byte(head + strings.Repeat("x", size-len(head)-len(tail)) + tail)
	}
	if _, refusal := configaudit.ScanMavenSettings(pad(configaudit.MavenSettingsMaxBytes)); refusal != "" {
		t.Fatalf("file at the limit refused: %q", refusal)
	}
	if _, refusal := configaudit.ScanMavenSettings(pad(configaudit.MavenSettingsMaxBytes + 1)); refusal != "size" {
		t.Fatalf("oversize refusal = %q, want size", refusal)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMavenSettingsWriter_ApplyReplansOnceWhenFileChanges(t *testing.T) {
	tests := []struct {
		name    string
		changes int
		wantErr bool
	}{
		{"one change replans", 1, false},
		{"repeated change gives up", 2, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, _, home, _ := newJavaTestCoordinator(t)
			seedMavenSettings(t, home, "insert-unrelated-entries.xml")
			settings := filepath.Join(home, ".m2", "settings.xml")
			w, closeHome, err := c.openWriter("https://registry.example.invalid/java", "fixture::dev:TESTSERIAL")
			if err != nil {
				t.Fatal(err)
			}
			defer closeHome()
			release, err := w.lock()
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			calls := 0
			_, err = w.apply(func(data []byte, _ bool) ([]byte, error) {
				calls++
				if calls <= tc.changes {
					edit := append(bytes.Clone(data), "<!-- user edit -->\n"...)
					if err := os.WriteFile(settings, edit, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return append(bytes.Clone(data), "<!-- planned -->\n"...), nil
			})
			if (err != nil) != tc.wantErr || calls != 2 {
				t.Fatalf("apply error = %v after %d plans, wantErr %v", err, calls, tc.wantErr)
			}
			got := string(mustReadFile(t, settings))
			if planned := strings.HasSuffix(got, "<!-- user edit -->\n<!-- planned -->\n"); planned == tc.wantErr {
				t.Fatalf("settings.xml after apply:\n%s", got)
			}
		})
	}
}

func TestMavenSettingsWriter_WriteRefusesMDMPair(t *testing.T) {
	c, _, home, _ := newJavaTestCoordinator(t)
	seed := seedMavenSettings(t, home, "audit-mdm-converged.xml")
	w, closeHome, err := c.openWriter("https://registry.example.invalid/java", "fixture::dev:TESTSERIAL")
	if err != nil {
		t.Fatal(err)
	}
	defer closeHome()
	release, err := w.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var refusal mavenRefusal
	if _, err := w.Write(JavaMavenOwnershipValue); !errors.As(err, &refusal) || refusal != "opposite_lane" {
		t.Fatalf("Write error = %v, want opposite_lane", err)
	}
	if got := mustReadFile(t, filepath.Join(home, ".m2", "settings.xml")); !bytes.Equal(got, seed) {
		t.Fatal("refused Write changed settings.xml")
	}
}
