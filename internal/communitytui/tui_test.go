package communitytui

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/model"
)

func browsing(mode string, w, h int) *tui {
	r := demoResult()
	r.AgentSkills = r.AgentSkills[:60] // enough to page through; all 911 make the tests slow
	return &tui{api: demoClient(mode), width: w, height: h, phase: phBrowse, res: r, whole: true, sum: summarize(r)}
}

// Every screen must fit the window exactly, or the terminal scrolls and breaks.
func TestEveryScreenFits(t *testing.T) {
	for _, size := range [][2]int{{56, 20}, {60, 24}, {80, 24}, {120, 40}, {30, 8}, {5, 2}} {
		for _, mode := range []string{"1", "offline", "managed"} {
			for p := phScan; p <= phProblem; p++ {
				m := browsing(mode, size[0], size[1])
				m.phase, m.account = p, "a…@example.com"
				m.api.linked = mode == "1"
				if mode == "managed" {
					m.customer, m.refused = "example", refusedAccount
				}
				m.problem = problem{title: "Your report may not be ready", text: strings.Repeat("words ", 25)}
				lines := strings.Split(m.View(), "\n")
				if len(lines) > size[1] || !m.tooSmall() && len(lines) != size[1] {
					t.Errorf("%v %s phase %d: %d lines", size, mode, p, len(lines))
				}
				for _, l := range lines {
					if ansi.StringWidth(l) > size[0] {
						t.Errorf("%v %s phase %d: line too wide: %q", size, mode, p, l)
					}
				}
			}
		}
	}
}

// Down alone must reach every entry and every row, also at the smallest size.
// Down visits every entry, one press each, and Space reaches every row of it.
func TestEverythingIsReachable(t *testing.T) {
	m := browsing("1", minWidth, minHeight)
	m.res.Summary.AgentSkillsCount = len(m.res.AgentSkills)
	m.sum = summarize(m.res)
	for i, c := range m.sum.Categories {
		if m.cur != i {
			t.Fatalf("at entry %d, want %d", m.cur, i)
		}
		var seen strings.Builder
		for {
			seen.WriteString(m.View())
			if m.page(); m.off == 0 {
				break
			}
		}
		if len(c.Rows) != c.N {
			t.Errorf("%s: %d rows for a count of %d", c.Label, len(c.Rows), c.N)
		}
		for _, r := range c.Rows {
			if !strings.Contains(seen.String(), r.Name) {
				t.Errorf("%s: never shown: %s", c.Label, r.Name)
			}
		}
		m.key("down")
	}
}

// Nothing may be sent by a key the person did not mean for the consent screen.
func TestConsent(t *testing.T) {
	m := browsing("1", 80, 24)
	m.key("enter")
	if m.phase != phReport || !strings.Contains(m.View(), "What is sent") {
		t.Fatal("Enter must show what is sent before anything else")
	}
	m.key("enter")
	if m.phase != phReport {
		t.Fatal("a double Enter must not consent")
	}
	m.entered = time.Time{}
	m.width = 30
	m.key("enter")
	if m.phase != phReport {
		t.Fatal("a screen that is not visible must not take consent")
	}
	m.width = 80
	m.key("right")
	m.key("enter")
	if m.phase != phBrowse || m.sent != sentNo || !strings.Contains(m.View(), "Nothing was sent.") {
		t.Fatal("Not now must go back and say that nothing was sent")
	}
}

// Cancelling sign-in is final: a late answer must not start the upload.
func TestCancelledSignIn(t *testing.T) {
	m := browsing("1", 80, 24)
	m.openReport()
	first := m.attempt
	m.Update(readyMsg{first, m.api, nil})
	if m.phase != phWait {
		t.Fatal("not waiting for sign-in")
	}
	m.key("esc")
	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	m.Update(pollMsg{first, sessionState{Status: statusClaimed, Account: "alice"}, nil})
	if m.phase != phWait || m.sent != sentNo {
		t.Fatal("an answer to the cancelled sign-in was used")
	}
}

// After an upload started and failed, no screen may claim that nothing was sent.
func TestUploadFailure(t *testing.T) {
	m := browsing("uploadfail", 80, 24)
	m.upload()
	m.Update(uploadedMsg{errors.New("service unavailable (HTTP 503)")})
	view := m.View()
	m.key("esc")
	all := strings.ToLower(view + m.View())
	for _, bad := range []string{"nothing was sent", "503"} {
		if strings.Contains(all, bad) {
			t.Errorf("shows %q after a failed upload", bad)
		}
	}
}

// The scan screen fills from the top, and its numbers match the results.
func TestLiveCounts(t *testing.T) {
	m := browsing("1", 80, 24)
	m.phase, m.found = phScan, map[string]found{}
	for i, e := range demoFound {
		if m.scanning() != i {
			t.Fatalf("working on row %d, want %d", m.scanning(), i)
		}
		e.Kind = "found"
		m.Update(stepMsg(e))
	}
	view := ansi.Strip(m.View())
	if !strings.Contains(view, "Agent skills") || !strings.Contains(view, "900+") || strings.Contains(view, "911") {
		t.Errorf("a partial count must show as a lower bound:\n%s", view)
	}
	for _, c := range m.sum.Categories {
		for _, r := range scanRows {
			if f := m.found[r.what]; r.label == c.Label && atLeast(f.n, f.min) != c.count() {
				t.Errorf("%s: %d during the scan, %s in the results", c.Label, f.n, c.count())
			}
		}
	}

	delete(m.found, "runtimes") // a check that is turned off
	if strings.Contains(ansi.Strip(m.View()), labelRuntimes) {
		t.Error("a skipped check must not be shown")
	}
}

// Someone can sign in before the scan ends. Nothing is sent until it does, and
// then the whole scan is.
func TestSignInBeforeTheScanEnds(t *testing.T) {
	m := browsing("1", 80, 24)
	m.whole = false
	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	m.Update(pollMsg{m.attempt, sessionState{Status: statusClaimed, Account: "alice"}, nil})
	if m.phase != phFinish || m.sent != sentNo {
		t.Fatal("part of a scan was sent")
	}
	last := demoResult()
	last.NPMRCAudit = &model.NPMRCAudit{}
	m.Update(scanDoneMsg{last, nil})
	if m.phase != phSend || m.sent != sentMaybe || m.res != last {
		t.Fatal("the whole scan must be sent when it ends")
	}

	// Cancelled while it finishes: the end of the scan must not send it.
	m = browsing("1", 80, 24)
	m.whole = false
	m.upload()
	m.key("esc")
	m.Update(scanDoneMsg{last, nil})
	if m.phase != phBrowse || m.sent != sentNo {
		t.Fatal("a cancelled report was sent")
	}
}

// The terminal lists what is installed. What needs fixing is for the full
// report, so no screen and no saved file may name a login file.
func TestRecommendationsAreForTheReport(t *testing.T) {
	r := demoResult()
	r.CredentialScan = &model.CredentialScanInfo{ScanComplete: true, Findings: []model.CredentialFinding{
		{SourceID: "aws_credentials", Category: "cloud", Location: "$HOME/.aws/credentials", Protection: "plaintext", Mode: "0644"}}}
	m := browsing("1", 100, 28)
	m.res, m.sum = r, summarize(r)
	shown := m.View() + markdown(r, nil)
	if strings.Contains(shown, ".aws") || strings.Contains(strings.ToLower(shown), "worth fixing") {
		t.Error("a login file is named outside the full report")
	}
	for _, want := range []string{"Sign in for your full report", "known attacks (IoCs)", "recommendations"} {
		if !strings.Contains(m.View(), want) {
			t.Errorf("the results screen does not say %q", want)
		}
	}
}

// Every line of the report box has the same width, at every size.
func TestReportBoxIsStraight(t *testing.T) {
	for w := minWidth; w <= maxWidth; w++ {
		for _, sent := range []sent{sentNo, sentYes} {
			m := browsing("1", w, minHeight)
			m.sent = sent
			for i, l := range m.reportBox(w) {
				if got := ansi.StringWidth(l); got != w-1 {
					t.Errorf("width %d, line %d is %d wide: %s", w, i, got, l)
				}
			}
		}
	}
}

// Whoever types the code gets the scan, so the code must be on the screen while
// the terminal waits, and only the answer to that code may start the upload.
func TestCode(t *testing.T) {
	m := browsing("1", minWidth, minHeight)
	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	if view := m.View(); !strings.Contains(view, m.api.code) || !strings.Contains(view, "Type this code") {
		t.Fatalf("the code is not shown:\n%s", view)
	}
	m.Update(pollMsg{m.attempt, sessionState{Status: "created"}, nil})
	if m.phase != phWait || m.sent != sentNo {
		t.Fatal("sent before anyone typed the code")
	}
	m.Update(pollMsg{m.attempt, sessionState{Status: statusClaimed, Account: "alice"}, nil})
	if m.phase != phSend {
		t.Fatal("the scan must be sent without another question")
	}
	m.Update(uploadedMsg{nil})
	if view := m.View(); m.phase != phDone || !strings.Contains(view, "You can close this now.") {
		t.Fatalf("does not say that it is done:\n%s", view)
	}
}

// The choice must be on the screen wherever Enter makes it, also in the smallest window.
func TestChoicesAreVisible(t *testing.T) {
	for p, want := range map[phase][]string{phReport: {"What is sent", "recognize this machine.", "Sign in and open report", "Not now"}, phDone: {"Close", "Back to results"}, phProblem: {"Try again", "Back to results"}} {
		m := browsing("managed", minWidth, minHeight)
		m.customer, m.phase, m.account = "example", p, "a…@example.com"
		m.problem = problem{title: "Your company has not turned this on", text: strings.Repeat("words ", 25)}
		view := strings.Join(strings.Fields(ansi.Strip(m.View())), " ")
		for _, w := range want {
			if !strings.Contains(view, w) {
				t.Errorf("phase %d does not show %q:\n%s", p, w, m.View())
			}
		}
	}
}

// Esc while the server still makes the session: it must not stay open there.
func TestCancelWhileOpening(t *testing.T) {
	m := browsing("1", 80, 24)
	m.openReport()
	first := m.attempt
	m.key("esc")
	if m.phase != phBrowse || !strings.Contains(m.View(), "Your scan was not sent.") {
		t.Fatal("Esc must go back")
	}
	if _, cmd := m.Update(readyMsg{first, m.api, nil}); cmd == nil || m.phase != phBrowse {
		t.Error("the late session was not cancelled")
	}
	if _, cmd := m.Update(readyMsg{first, m.api, errors.New("offline")}); cmd != nil {
		t.Error("there is no session to cancel")
	}
}

// C copies exactly the code. A late answer must not mark the next code as copied.
func TestCopyCode(t *testing.T) {
	if copyCommand() == nil {
		t.Skip("no clipboard program on this system")
	}
	old := copyText
	defer func() { copyText = old }()
	var got string
	var fails error
	copyText = func(s string) error { got = s; return fails }

	m := browsing("1", minWidth, minHeight)
	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	_, cmd := m.key("c")
	done := cmd()
	m.Update(done)
	if got != m.api.code || m.phase != phWait || !strings.Contains(m.View(), "✓ Copied") {
		t.Fatalf("copied %q:\n%s", got, m.View())
	}

	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	m.Update(done)
	if strings.Contains(m.View(), "✓ Copied") {
		t.Error("a new code shows as copied")
	}
	fails = errors.New("no clipboard")
	_, cmd = m.key("C")
	m.Update(cmd())
	if view := m.View(); strings.Contains(view, "✓ Copied") || !strings.Contains(view, "could not be copied") {
		t.Errorf("does not say that copying failed:\n%s", view)
	}
}

// On a managed machine the terminal says which account to use, explains a
// refusal, and still accepts the right account after a wrong one.
func TestManagedMachine(t *testing.T) {
	m := browsing("managed", 80, 24)
	shows := func(want string) {
		t.Helper()
		if text := strings.Join(strings.Fields(ansi.Strip(m.View())), " "); !strings.Contains(text, want) {
			t.Errorf("does not show %q:\n%s", want, text)
		}
	}
	shows("Sign in for your full report")
	m.customer = "example"
	shows("Sign in with your work account.")
	m.enter(phReport)
	shows("Your company manages this machine")
	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	shows("Use your work account.")
	m.Update(pollMsg{m.attempt, sessionState{Status: "created", Refused: refusedAccount}, nil})
	if m.phase != phWait {
		t.Fatal("a wrong account must not end the sign-in")
	}
	shows("does not belong to the company")
	m.Update(pollMsg{m.attempt, sessionState{Status: statusClaimed, Account: "alice"}, nil})
	if m.phase != phSend || m.account != "alice" {
		t.Fatal("the right account was not accepted")
	}
	m.sent = sentNo

	m.openReport()
	m.Update(readyMsg{m.attempt, m.api, nil})
	if m.refused != "" {
		t.Error("a new sign-in keeps the old refusal")
	}
	m.Update(pollMsg{m.attempt, sessionState{Status: "created", Refused: refusedOff}, nil})
	if m.phase != phProblem {
		t.Fatal("still waiting for a report the company has turned off")
	}
	shows("Your company has not turned this on")
	shows("Your scan was not sent.")
}

func TestManagedBy(t *testing.T) {
	old := config.CustomerID
	defer func() { config.CustomerID = old }()
	for in, want := range map[string]string{"{{CUSTOMER_ID}}": "", "": "", "example": "example"} {
		config.CustomerID = in
		if got := managedBy(); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
