package communitytui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/config"
)

func TestManagedMachineAsksBeforeTheScan(t *testing.T) {
	answer, status, got := "", http.StatusOK, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(body))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	t.Setenv(APIEnv, srv.URL)
	t.Setenv(pageEnv, "k3x7m2p9qa")
	t.Setenv(pageSecretEnv, strings.Repeat("s", 40))
	c := clientFromEnv()

	if ok, err := c.allowed(""); !ok || err != nil || len(got) != 0 {
		t.Error("a personal machine asks nothing", ok, err, got)
	}
	if ok, err := (*client)(nil).allowed("example"); !ok || err != nil {
		t.Error("without an address nothing can be asked or sent", ok, err)
	}
	for _, tc := range []struct {
		answer string
		status int
		ok     bool
		fails  bool
	}{
		{`{"allowed":true}`, 200, true, false},
		{`{"allowed":false}`, 200, false, false},
		{`{}`, 200, false, false},
		{`{"error":"x"}`, 500, false, true},
		{``, 404, false, true},
	} {
		answer, status = tc.answer, tc.status
		if ok, err := c.allowed("example"); ok != tc.ok || (err != nil) != tc.fails {
			t.Errorf("%d %s: got %v, %v", tc.status, tc.answer, ok, err)
		}
	}
	want := `POST /v1/device-scans/check {"customer_id":"example","page":"k3x7m2p9qa","page_secret":"` + strings.Repeat("s", 40) + `"}`
	if got[0] != want {
		t.Errorf("sent %s, want %s", got[0], want)
	}

	// Run must not reach the scan: it would use the nil executor.
	old := config.CustomerID
	config.CustomerID = "example"
	defer func() { config.CustomerID = old }()
	answer, status, got = `{"allowed":false}`, http.StatusOK, nil
	if err := Run(nil, &cli.Config{NonInteractive: true}); err != nil || len(got) != 1 {
		t.Error("the page already knows, so nothing else is sent", err, got)
	}
	status, got = http.StatusInternalServerError, nil
	if err := Run(nil, &cli.Config{NonInteractive: true}); err == nil || !strings.Contains(strings.Join(got, "\n"), stepStopped) {
		t.Error("the page must not wait after a failure", err, got)
	}
}
