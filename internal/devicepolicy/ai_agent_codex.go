package devicepolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"golang.org/x/net/websocket"
)

const (
	codexCallTimeout = 5 * time.Second
	maxCodexMessage  = 4 << 20
	// maxCodexThreads bounds how many loaded chats one pass checks.
	maxCodexThreads = 256
)

// codexControl is a short-lived control connection to the running Codex daemon.
// It asks only for loaded thread ids and hook definitions, never for the thread
// listing or reading methods, which return chat text.
type codexControl struct {
	ctx     context.Context // bounds the whole connection
	ws      *websocket.Conn
	nextID  int
	version string
}

// errNoCodexDaemon means nothing listens, so there is no open chat to refresh.
var errNoCodexDaemon = errors.New("devicepolicy: no Codex daemon is running")

var codexAgentVersionRE = regexp.MustCompile(`^[^/]*/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)`)

// openCodexControl connects to the daemon serving codexHome and checks that it
// really serves that home before anything is written on its word.
func openCodexControl(ctx context.Context, codexHome string) (*codexControl, error) {
	conn, err := dialCodexControl(codexHome)
	if err != nil {
		return nil, err
	}
	c, err := newCodexControl(ctx, conn, codexHome)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func newCodexControl(ctx context.Context, conn net.Conn, codexHome string) (*codexControl, error) {
	if err := conn.SetDeadline(codexDeadline(ctx)); err != nil {
		return nil, err
	}
	cfg, err := websocket.NewConfig("ws://localhost/", "http://localhost/")
	if err != nil {
		return nil, err
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		return nil, fmt.Errorf("devicepolicy: Codex control handshake: %w", err)
	}
	ws.MaxPayloadBytes = maxCodexMessage
	c := &codexControl{ctx: ctx, ws: ws}
	var hello struct {
		UserAgent string `json:"userAgent"`
		CodexHome string `json:"codexHome"`
	}
	if err := c.call("initialize", map[string]any{
		"clientInfo":   map[string]string{"name": "stepsecurity-dev-machine-guard", "title": "Dev Machine Guard", "version": AgentVersion()},
		"capabilities": map[string]bool{"experimentalApi": true},
	}, &hello); err != nil {
		return nil, err
	}
	if !sameDir(hello.CodexHome, codexHome) {
		return nil, errors.New("devicepolicy: the Codex daemon serves another home")
	}
	if m := codexAgentVersionRE.FindStringSubmatch(hello.UserAgent); m != nil {
		c.version = m[1]
	}
	return c, websocket.JSON.Send(ws, map[string]string{"method": "initialized"})
}

func codexDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(codexCallTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		return d
	}
	return deadline
}

func sameDir(a, b string) bool {
	a, aerr := filepath.EvalSymlinks(a)
	b, berr := filepath.EvalSymlinks(b)
	return aerr == nil && berr == nil && a == b
}

func (c *codexControl) close() { _ = c.ws.Close() }

// call sends one request and waits for its reply, skipping notifications.
func (c *codexControl) call(method string, params, out any) error {
	if err := c.ws.SetDeadline(codexDeadline(c.ctx)); err != nil {
		return err
	}
	c.nextID++
	if err := websocket.JSON.Send(c.ws, map[string]any{"id": c.nextID, "method": method, "params": params}); err != nil {
		return fmt.Errorf("devicepolicy: Codex %s: %w", method, err)
	}
	for {
		var reply struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := websocket.JSON.Receive(c.ws, &reply); err != nil {
			return fmt.Errorf("devicepolicy: Codex %s: %w", method, err)
		}
		if reply.Method != "" || string(reply.ID) != fmt.Sprint(c.nextID) {
			continue
		}
		if len(reply.Error) > 0 {
			// The message can quote configuration, so it is not passed on.
			return fmt.Errorf("devicepolicy: Codex refused %s", method)
		}
		if len(reply.Result) == 0 || string(reply.Result) == "null" {
			return fmt.Errorf("devicepolicy: Codex %s gave no result", method)
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(reply.Result, out)
	}
}

// managedHooksOnly reports an administrator rule that ignores user hooks.
func (c *codexControl) managedHooksOnly() (bool, error) {
	var out struct {
		Requirements *struct {
			AllowManagedHooksOnly bool `json:"allowManagedHooksOnly"`
		} `json:"requirements"`
	}
	err := c.call("configRequirements/read", nil, &out)
	return err == nil && out.Requirements != nil && out.Requirements.AllowManagedHooksOnly, err
}

type codexHook struct {
	Key         string  `json:"key"`
	EventName   string  `json:"eventName"`
	HandlerType string  `json:"handlerType"`
	Command     string  `json:"command"`
	Matcher     string  `json:"matcher"`
	TimeoutSec  int     `json:"timeoutSec"`
	Source      string  `json:"source"`
	SourcePath  string  `json:"sourcePath"`
	PluginID    *string `json:"pluginId"`
	IsManaged   bool    `json:"isManaged"`
	Enabled     bool    `json:"enabled"`
	Async       bool    `json:"async"`
	CurrentHash string  `json:"currentHash"`
	TrustStatus string  `json:"trustStatus"`
}

func (h codexHook) trusted() bool { return h.Enabled && h.TrustStatus == "trusted" }

// policyHook finds this agent's own hook in one listing, by every field the
// listing gives. nil means the listing does not hold exactly one such hook.
func (c *codexControl) policyHook(params map[string]any, command, hooksFile string) (*codexHook, error) {
	var out struct {
		Data []struct {
			Hooks  []codexHook       `json:"hooks"`
			Errors []json.RawMessage `json:"errors"`
		} `json:"data"`
	}
	if err := c.call("hooks/list", params, &out); err != nil {
		return nil, err
	}
	var found *codexHook
	for _, d := range out.Data {
		if len(d.Errors) > 0 {
			return nil, errors.New("devicepolicy: Codex could not load its hooks")
		}
		for _, h := range d.Hooks {
			if h.Command != command || h.EventName != "preToolUse" || h.HandlerType != "command" || h.Matcher != policyHookMatcher ||
				h.TimeoutSec != policyHookTimeout || h.Source != "user" || h.PluginID != nil || h.IsManaged || h.Async ||
				h.Key == "" || h.CurrentHash == "" || !sameDir(filepath.Dir(h.SourcePath), filepath.Dir(hooksFile)) ||
				filepath.Base(h.SourcePath) != filepath.Base(hooksFile) {
				continue
			}
			if found != nil {
				return nil, nil
			}
			found = &h
		}
	}
	return found, nil
}

// reload makes open chats pick up the user's configuration. With a hook, it
// first records approval of that one definition.
func (c *codexControl) reload(approve *codexHook) error {
	edits := []any{}
	if approve != nil {
		edits = append(edits, map[string]any{
			"keyPath": "hooks.state", "mergeStrategy": "upsert",
			"value": map[string]any{approve.Key: map[string]string{"trusted_hash": approve.CurrentHash}},
		})
	}
	return c.call("config/batchWrite", map[string]any{"edits": edits, "reloadUserConfig": true}, nil)
}

// loadedThreads returns the ids of the chats the daemon holds in memory.
func (c *codexControl) loadedThreads() ([]string, error) {
	var ids []string
	params := map[string]any{}
	for {
		var out struct {
			Data       []string `json:"data"`
			NextCursor *string  `json:"nextCursor"`
		}
		if err := c.call("thread/loaded/list", params, &out); err != nil {
			return nil, err
		}
		if out.Data == nil || slices.Contains(out.Data, "") {
			return nil, errors.New("devicepolicy: Codex gave no list of loaded chats")
		}
		if ids = append(ids, out.Data...); len(ids) > maxCodexThreads {
			return nil, errors.New("devicepolicy: too many loaded Codex chats")
		}
		if out.NextCursor == nil {
			return ids, nil
		}
		if len(out.Data) == 0 {
			return nil, errors.New("devicepolicy: Codex gave an empty page of loaded chats")
		}
		params["cursor"] = *out.NextCursor
	}
}

// codexHookResult says how far the policy hook is proven active.
type codexHookResult struct {
	trusted bool // some listing shows this exact definition approved
	active  bool // every loaded chat does, with the current settings
	// reloaded means the daemon confirmed loading the user's configuration.
	reloaded bool
	hook     *codexHook
}

// activateHook approves the policy hook found on disk, if needed, and checks
// every loaded chat for it. changed means the daemon has not confirmed loading
// earlier settings edits, so open chats need a reload. A chat without the hook
// is not an error: a short-lived helper chat has none, and the next pass looks
// again. record runs before an approval is requested, so that it can be taken
// back later.
func (c *codexControl) activateHook(codexHome, command, hooksFile string, changed bool, record func(*codexHook) error) (r codexHookResult, err error) {
	disk := map[string]any{"cwds": []string{codexHome}}
	hook, err := c.policyHook(disk, command, hooksFile)
	if err != nil || hook == nil || !hook.Enabled {
		return r, err // a hook the user switched off stays off
	}
	r.trusted, r.hook = hook.trusted(), hook
	if !r.trusted {
		if err := record(hook); err != nil {
			return r, err
		}
		err = c.reload(hook)
		r.reloaded = err == nil
		// The listing decides, whatever the write reported.
		if hook, lerr := c.policyHook(disk, command, hooksFile); lerr == nil && hook != nil {
			r.trusted = hook.trusted()
		}
		if err != nil && !r.trusted {
			return r, err
		}
	} else if changed {
		if err := c.reload(nil); err != nil {
			return r, err
		}
		r.reloaded = true
	}
	live, all, err := c.threadsWithHook(command, hooksFile)
	if err == nil && !all && !r.reloaded {
		// Left over from an earlier pass that could not confirm its reload.
		if err = c.reload(nil); err == nil {
			r.reloaded = true
			r.trusted = r.trusted || live
			live, all, err = c.threadsWithHook(command, hooksFile)
		}
	}
	r.trusted = r.trusted || live
	r.active = err == nil && all && r.trusted && (r.reloaded || !changed)
	return r, err
}

func (c *codexControl) threadsWithHook(command, hooksFile string) (anyLive, allLive bool, err error) {
	ids, err := c.loadedThreads()
	if err != nil {
		return false, false, err
	}
	allLive = true
	for _, id := range ids {
		hook, err := c.policyHook(map[string]any{"threadId": id}, command, hooksFile)
		if err != nil {
			return anyLive, false, err
		}
		live := hook != nil && hook.trusted()
		anyLive, allLive = anyLive || live, allLive && live
	}
	return anyLive, allLive, nil
}
