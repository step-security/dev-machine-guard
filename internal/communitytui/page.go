package communitytui

import (
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"
)

// The web page with the scan command follows this scan. The install script gets
// an id from that command and a secret of its own, and passes both on here.
const (
	pageEnv       = "DMG_COMMUNITY_PAGE"
	pageSecretEnv = "DMG_COMMUNITY_PAGE_SECRET" // #nosec G101 -- the name of a variable
)

// The steps that the page learns. Nothing about this machine is sent with them.
const (
	stepScanning = "scanning"
	stepResults  = "results"
	stepStopped  = "stopped"
)

var (
	pagePattern       = regexp.MustCompile(`^[a-z0-9]{10}$`)
	pageSecretPattern = regexp.MustCompile(`^[A-Za-z0-9]{32,128}$`)
)

// webPage is the page that waits for this scan. A nil webPage does nothing.
type webPage struct {
	id, secret string
	mu         sync.Mutex // one report at a time, so they arrive in order
}

func webPageFromEnv() *webPage {
	p := &webPage{id: os.Getenv(pageEnv), secret: os.Getenv(pageSecretEnv)}
	if !pagePattern.MatchString(p.id) || !pageSecretPattern.MatchString(p.secret) {
		return nil
	}
	return p
}

// report tells the page how far the scan is. Best effort: the page is a help,
// and the scan works without it.
func (c *client) report(step string) {
	if c == nil || c.web == nil || c.demo != nil {
		return
	}
	c.web.mu.Lock()
	defer c.web.mu.Unlock()
	as := client{api: c.api, secret: c.web.secret, http: httpClient(3 * time.Second)}
	_ = as.do(http.MethodPut, "/v1/device-scan-pages/"+c.web.id, map[string]string{"step": step}, nil)
}
