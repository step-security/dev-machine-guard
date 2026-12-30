package communitytui

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/model"
)

func TestTrustedURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://api.stepsecurity.io": true, "http://127.0.0.1:8787": true, "": false,
		"http://api.stepsecurity.io": false, "https://stepsecurity.io.example.com": false, "https://evilstepsecurity.io": false,
		"https://x@api.stepsecurity.io": false, "http://192.0.2.1": false, "file:///etc/passwd": false,
	} {
		if got := trustedURL(raw, ".stepsecurity.io"); got != want {
			t.Errorf("%q: %v", raw, got)
		}
	}
}

// The scan goes over the wire once, gzipped, with the secret in a header, and
// without the serial number and account of this machine.
func TestUpload(t *testing.T) {
	var sent string
	var calls []string
	mux := http.NewServeMux()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if strings.HasPrefix(r.URL.Path, "/v1/device-scans/") && r.Header.Get("X-Scan-Secret") != "secret" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()
	mux.HandleFunc("POST /v1/device-scans", func(w http.ResponseWriter, r *http.Request) {
		if in, _ := io.ReadAll(r.Body); string(in) != `{"host":"alice-laptop","platform":"darwin","customer_id":"example","device_id":"SERIAL"}` {
			t.Errorf("start sent %s", in)
		}
		_, _ = io.WriteString(w, `{"id":"scan1","secret":"secret","code":"ABC-DEF","page_url":"`+srv.URL+`/me/device?scan=scan1"}`)
	})
	mux.HandleFunc("POST /v1/device-scans/scan1/upload-url", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Size int }
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Size == 0 {
			t.Error("no size")
		}
		_, _ = io.WriteString(w, `{"upload_url":"`+srv.URL+`/put","content_type":"application/gzip"}`)
	})
	mux.HandleFunc("PUT /put", func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scan-Secret") != "" {
			t.Error("the secret went to the storage service")
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		data, _ := io.ReadAll(zr)
		sent = string(data)
	})
	mux.HandleFunc("POST /v1/device-scans/scan1/complete", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })

	t.Setenv(APIEnv, srv.URL)
	c := clientFromEnv()
	if err := c.create(machine{Host: "alice-laptop", Platform: "darwin", Customer: "example", DeviceID: "SERIAL"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.page, "secret") || c.code != "ABC-DEF" {
		t.Error("wrong page or code")
	}
	res := demoResult()
	res.Device.SerialNumber, res.Device.UserIdentity = "SERIAL1", "alice@example.com"
	if err := c.upload(res); err != nil {
		t.Fatal(err)
	}
	if want := "POST /v1/device-scans/scan1/complete"; calls[len(calls)-1] != want {
		t.Errorf("last call %q", calls[len(calls)-1])
	}
	if !strings.Contains(sent, "alice-laptop") || strings.Contains(sent, "SERIAL1") || strings.Contains(sent, "alice@example.com") {
		t.Error("the upload is not the scan without its serial number and account")
	}
	if res.Device.SerialNumber != "SERIAL1" {
		t.Error("the scan itself was changed")
	}
}

// The address check would mean nothing if a redirect could lead elsewhere.
func TestNoRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	away := http.RedirectHandler(other.URL, http.StatusTemporaryRedirect)
	mux.Handle("/v1/device-scans/moved", away)
	mux.Handle("/put", away)
	mux.HandleFunc("/v1/device-scans/scan1/upload-url", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"upload_url":"`+srv.URL+`/put","content_type":"application/gzip"}`)
	})
	mux.HandleFunc("/v1/device-scans/scan1/complete", func(http.ResponseWriter, *http.Request) {})

	t.Setenv(APIEnv, srv.URL)
	c := clientFromEnv()
	c.id, c.secret = "moved", "secret"
	if _, err := c.state(); err == nil || reached {
		t.Errorf("the API client followed a redirect: err %v, reached %v", err, reached)
	}
	c.id = "scan1"
	if err := c.upload(demoResult()); err == nil || reached {
		t.Errorf("the upload followed a redirect: err %v, reached %v", err, reached)
	}
}

func TestACL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS access lists")
	}
	for rule, want := range map[string]bool{"": false, "group:everyone deny delete": false, "group:everyone allow list,search": true} {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if rule != "" {
			if out, err := exec.Command("/bin/chmod", "+a", rule, dir).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", dir).Run() }) // or it cannot be deleted
		}
		if got := aclAllows(dir); got != want {
			t.Errorf("%q: got %v, want %v", rule, got, want)
		}
	}
	if !aclAllows(filepath.Join(t.TempDir(), "missing")) {
		t.Error("an unknown folder must not count as closed")
	}
}

func TestFolderClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX modes")
	}
	home := t.TempDir()
	t.Setenv("HOME", "/var/empty") // under sudo it is another person's
	for dir, mode := range map[string]os.FileMode{"open": 0o755, "closed": 0o700} {
		if err := os.Mkdir(filepath.Join(home, dir), mode); err != nil {
			t.Fatal(err)
		}
	}
	f := model.CredentialFinding{Location: "$HOME/closed/config.json", Mode: "0644"}
	if !folderClosed(f, home) {
		t.Error("a closed folder protects its files")
	}
	if folderClosed(model.CredentialFinding{Location: "$VOLUME/x/config.json", Mode: "0644"}, home) {
		t.Error("an unknown place is not known to be closed")
	}
}
