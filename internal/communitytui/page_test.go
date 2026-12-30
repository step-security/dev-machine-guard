package communitytui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebPageFollowsTheScan(t *testing.T) {
	const page = "k3x7m2p9qa"
	secret := strings.Repeat("s", 40)
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("X-Scan-Secret")+" "+string(body))
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `{"id":"scan1","secret":"other","code":"ABC-DEF","linked":true,"page_url":"http://127.0.0.1/dev-machine-scan?page=`+page+`"}`)
		}
	}))
	defer srv.Close()
	t.Setenv(APIEnv, srv.URL)
	t.Setenv(pageEnv, page)
	t.Setenv(pageSecretEnv, secret)

	c := clientFromEnv()
	c.report(stepScanning)
	if want := "PUT /v1/device-scan-pages/" + page + " " + secret + ` {"step":"scanning"}`; len(got) != 1 || got[0] != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if err := c.create(machine{Host: "alice-laptop", Platform: "darwin"}); err != nil || !c.linked {
		t.Fatal("not linked", err)
	}
	if !strings.Contains(got[1], `"page":"`+page+`","page_secret":"`+secret+`"`) {
		t.Errorf("start sent %s", got[1])
	}
	c.report(stepStopped)
	if !strings.Contains(got[2], secret) {
		t.Error("the page needs its own secret, not the one of the hand-off")
	}

	t.Setenv(DemoEnv, "1")
	m := browsing("1", 80, 24)
	m.api = c
	m.enter(phWait)
	if view := m.View(); !strings.Contains(view, "Go back to the page") || strings.Contains(view, "http") {
		t.Errorf("a linked page is already open:\n%s", view)
	}

	for _, bad := range [][2]string{{"", secret}, {page, ""}, {"../../x", secret}, {page, "short"}} {
		t.Setenv(pageEnv, bad[0])
		t.Setenv(pageSecretEnv, bad[1])
		if webPageFromEnv() != nil {
			t.Errorf("accepted %q", bad)
		}
	}
	var none *client
	none.report(stepStopped)
}
