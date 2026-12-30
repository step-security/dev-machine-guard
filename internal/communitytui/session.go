package communitytui

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/detector/rules"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/output"
	"github.com/step-security/dev-machine-guard/internal/winproc"
)

// APIEnv is the address of the StepSecurity API, set by the install script.
// Without it the scan works, and nothing can be sent.
const APIEnv = "DMG_COMMUNITY_API"

var errSessionGone = errors.New("session expired")

// Status of a scan on the server that the terminal acts on.
const (
	statusClaimed   = "claimed" // a person signed in and connected this machine
	statusCancelled = "cancelled"
)

// machine is what the server learns before anyone signs in. Customer decides
// about the setting of that company and keeps offers of our product out of the
// report. DeviceID tells machines apart.
type machine struct {
	Host     string `json:"host"`
	Platform string `json:"platform"`
	Customer string `json:"customer_id,omitempty"`
	DeviceID string `json:"device_id,omitempty"`

	Page       string `json:"page,omitempty"` // see webPage
	PageSecret string `json:"page_secret,omitempty"`
}

// machineCheck is all that the server learns before the scan.
type machineCheck struct {
	Customer   string `json:"customer_id"`
	Page       string `json:"page,omitempty"` // see webPage
	PageSecret string `json:"page_secret,omitempty"`
}

// managedBy is the customer id of the agent on this machine, or "". The agent
// API key is never used here.
func managedBy() string {
	if strings.Contains(config.CustomerID, "{{") {
		return ""
	}
	return strings.TrimSpace(config.CustomerID)
}

type sessionState struct {
	Status  string `json:"status"`
	Account string `json:"account"`
}

// client talks to the API. The secret stays in this process: the browser gets
// the id only, so a link that someone else sees cannot send or read a scan.
type client struct {
	api    string
	id     string
	secret string
	code   string // shown here only; the person types it in the browser
	page   string
	web    *webPage // the page the command came from, or nil
	linked bool     // that page knows about this hand-off, so no new one opens
	http   *http.Client
	demo   *demoAPI // set in demo mode only: nothing goes over the network
}

// clientFromEnv returns nil when no API is configured, or when it is neither
// StepSecurity nor this machine.
func clientFromEnv() *client {
	api := strings.TrimRight(os.Getenv(APIEnv), "/")
	if !trustedURL(api, ".stepsecurity.io") {
		return nil
	}
	return &client{api: api, web: webPageFromEnv(), http: httpClient(15 * time.Second)}
}

// httpClient does not follow redirects: every address is checked before use,
// and a redirect would lead past that check. A redirect is then an error.
func httpClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// trustedURL accepts https on a host below suffix, and http on this machine for tests.
func trustedURL(raw, suffix string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return strings.HasSuffix(strings.ToLower(u.Hostname()), suffix) && u.Port() == ""
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "http" && ip != nil && ip.IsLoopback()
}

func (c *client) do(method, path string, in, out any) error {
	if c.demo != nil {
		return c.demo.do(method, path, out)
	}
	body := []byte("{}")
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(method, c.api+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secret != "" {
		req.Header.Set("X-Scan-Secret", c.secret)
	}
	return c.send(c.http, req, out)
}

func (c *client) send(with *http.Client, req *http.Request, out any) error {
	resp, err := with.Do(req) // #nosec G704 -- trustedURL limits the host, and redirects are not followed
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return errSessionGone
	case resp.StatusCode >= 300:
		var e struct{ Error string }
		_ = json.Unmarshal(data, &e)
		return fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// fileRules gets the rules of the suspicious file check. It sends nothing about
// this machine. Without rules the check does not run, and the report says so.
func (c *client) fileRules(context.Context) rules.RuleSet {
	var rs rules.RuleSet
	if c == nil || c.demo != nil {
		return rs
	}
	if c.do(http.MethodGet, "/v1/device-scans/rules", nil, &rs) != nil || rs.Prepare() != nil {
		return rules.RuleSet{}
	}
	return rs
}

const reportsOffText = "Your company manages this device and has not turned on personal reports. Ask your admin."

// allowed asks, before the scan of a machine that a company manages, whether
// that company lets people scan it. Any failure to ask counts as a no.
func (c *client) allowed(customer string) (bool, error) {
	if c == nil || customer == "" {
		return true, nil
	}
	in := machineCheck{Customer: customer}
	if c.web != nil {
		in.Page, in.PageSecret = c.web.id, c.web.secret
	}
	var out struct{ Allowed bool }
	err := c.do(http.MethodPost, "/v1/device-scans/check", in, &out)
	return out.Allowed, err
}

// create starts the hand-off to the browser. The person sees the name and
// platform there, to know which machine is waiting.
func (c *client) create(on machine) error {
	var s struct {
		ID, Secret, Code string
		PageURL          string `json:"page_url"`
		Linked           bool   `json:"linked"`
	}
	c.secret = ""
	if c.web != nil {
		c.web.mu.Lock() // a report on its way must not replace the code step
		defer c.web.mu.Unlock()
		on.Page, on.PageSecret = c.web.id, c.web.secret
	}
	if err := c.do(http.MethodPost, "/v1/device-scans", on, &s); err != nil {
		return err
	}
	if !trustedURL(s.PageURL, ".stepsecurity.io") && c.demo == nil {
		return errors.New("the server sent an unexpected page address")
	}
	c.id, c.secret, c.code, c.page, c.linked = s.ID, s.Secret, plain(s.Code), s.PageURL, s.Linked
	return nil
}

func (c *client) state() (sessionState, error) {
	var s sessionState
	err := c.do(http.MethodGet, "/v1/device-scans/"+c.id, nil, &s)
	return s, err
}

// cancel tells the server that this scan will not come. Best effort.
func (c *client) cancel() {
	if c != nil && c.id != "" {
		_ = c.do(http.MethodDelete, "/v1/device-scans/"+c.id, nil, nil)
	}
}

// upload sends the scan. It is reached only after the person chose to send it
// and typed the code that this terminal showed. A repeat is harmless.
func (c *client) upload(res *model.ScanResult) error {
	path := "/v1/device-scans/" + c.id
	if c.demo != nil {
		return c.demo.do(http.MethodPost, path+"/complete", nil)
	}
	scan, err := packScan(res)
	if err != nil {
		return err
	}
	var to struct {
		UploadURL   string `json:"upload_url"`
		ContentType string `json:"content_type"`
	}
	if err := c.do(http.MethodPost, path+"/upload-url", map[string]int{"size": len(scan)}, &to); err != nil {
		return err
	}
	if !trustedURL(to.UploadURL, ".amazonaws.com") {
		return errors.New("the server sent an unexpected upload address")
	}
	req, err := http.NewRequest(http.MethodPut, to.UploadURL, bytes.NewReader(scan))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", to.ContentType)
	slow := httpClient(5 * time.Minute)
	if err := c.send(slow, req, nil); err != nil {
		if errors.Is(err, errSessionGone) {
			return errors.New("the upload address did not work") // about the address, not the session
		}
		return err
	}
	var done struct {
		PageURL string `json:"page_url"`
	}
	var unread *json.SyntaxError // the scan has arrived; only the address is missing
	if err := c.do(http.MethodPost, path+"/complete", nil, &done); err != nil && !errors.As(err, &unread) {
		return err
	}
	if trustedURL(done.PageURL, ".stepsecurity.io") {
		c.page = done.PageURL // the report, not the page that asked for the code
	}
	return nil
}

// packScan is the scan as it is sent: gzipped, without the serial number and
// account details of this machine, which the report does not use.
func packScan(res *model.ScanResult) ([]byte, error) {
	out := *res
	out.Device = model.Device{Hostname: res.Device.Hostname, Platform: res.Device.Platform, OSVersion: res.Device.OSVersion}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := errors.Join(output.JSON(zw, &out), zw.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// folderClosed reports whether a folder above a login file is closed to other
// accounts. home is what $HOME stands for in the finding. Then nobody else can read the file, whatever its own mode says.
func folderClosed(f model.CredentialFinding, home string) bool {
	path := f.ResolvedLocation
	if path == "" {
		path = f.Location
	}
	if rest, ok := strings.CutPrefix(path, "$HOME"); ok {
		path = home + rest
	}
	if f.Mode == "" || !filepath.IsAbs(path) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if fi, err := os.Stat(dir); err == nil && fi.Mode().Perm()&0o011 == 0 && !aclAllows(dir) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// aclAllows reports whether a macOS access list lets someone in whom the mode
// keeps out, or whether that is unknown. Most home folders have a list that only
// denies. Elsewhere the mode already covers access lists.
func aclAllows(dir string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := osexec.CommandContext(ctx, "/bin/ls", "-lLde", dir) // #nosec G204 -- fixed program, absolute path as its one operand
	winproc.HideWindow(cmd)
	out, err := cmd.Output()
	return err != nil || strings.Contains(string(out), " allow ")
}

// maskAccount shortens an email for display: "alice@example.com" -> "a…@example.com".
func maskAccount(a string) string {
	at := strings.LastIndex(a, "@")
	if at <= 0 {
		return a
	}
	r := []rune(a[:at])
	return string(r[:1]) + "…" + a[at:]
}
