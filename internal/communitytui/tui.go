// Package communitytui is the interactive community scan: a full-screen
// inventory of what the scan found, and one way into the full report.
//
// The scan result stays on this machine unless the person chooses "Sign in and
// open report", signs in in the browser, and then confirms here that the account
// is theirs. The scan is uploaded once, after that. With no API configured,
// nothing can be uploaded at all.
package communitytui

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"runtime"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/term"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/winproc"
)

type phase int

const (
	phScan    phase = iota // the scan is running
	phBrowse               // the explorer: list and detail
	phReport               // what the full report gives and what is sent; the choice
	phOpen                 // consent given: creating a session
	phWait                 // waiting for sign-in in the browser
	phConfirm              // someone signed in: is it the person at this terminal?
	phFinish               // confirmed, but the scan is still running
	phSend                 // confirmed: uploading
	phDone                 // the report is ready
	phProblem              // something failed; m.problem says what
)

// sent is what we know about the upload. It decides what the screens may claim.
type sent int

const (
	sentNo    sent = iota
	sentMaybe      // an upload started and was not confirmed
	sentYes
)

type (
	stepMsg      progress.StepEvent
	firstLookMsg struct { // everything the screens show is known; the scan goes on
		res  *model.ScanResult
		gaps []string
	}
	scanDoneMsg struct {
		res *model.ScanResult
		err error
	}
	tickMsg  struct{}
	readyMsg struct { // a terminal-created session is ready
		attempt int
		api     *client
		err     error
	}
	pollMsg struct {
		attempt int
		state   sessionState
		err     error
	}
	uploadedMsg struct{ err error }
)

// problem is a failure in plain words, with what to do next.
type problem struct {
	title, text string
	retry       func() (tea.Model, tea.Cmd)
}

type tui struct {
	collect  func() (*model.ScanResult, error)
	api      *client
	customer string // of the agent on this machine, "" when nobody manages it
	refused  string // why the last sign-in was not accepted

	width, height int
	frame         int
	found         map[string]found // live counts, by scanRow.what
	phase         phase
	entered       time.Time // when this phase was entered

	res   *model.ScanResult
	whole bool     // the scan has ended: res is complete and can be sent
	gaps  []string // what the scan left out, for the saved report
	sum   summary

	cur    int // chosen entry
	off    int // first visible line of the detail pane
	choice int // 0 = first button, 1 = second

	attempt int // sign-in attempt; answers to a cancelled one are ignored
	sent    sent
	account string
	flash   string
	problem problem
}

var errScanFailed = errors.New("the scan did not finish")

// Run runs the interactive scan. Without a terminal to draw in, which is how a
// script or an AI agent runs it, it saves the report and prints the main points.
func Run(exec executor.Executor, cfg *cli.Config) error {
	if cfg.NonInteractive || !term.IsTerminal(os.Stdout.Fd()) {
		return runPlain(exec, cfg)
	}
	opts := []tea.ProgramOption{tea.WithAltScreen()}
	// `curl ... | sh` leaves stdin on the pipe; read keys from the terminal.
	if !term.IsTerminal(os.Stdin.Fd()) {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return fmt.Errorf("the interactive scan needs a terminal for input: %w", err)
		}
		defer func() { _ = tty.Close() }()
		opts = append(opts, tea.WithInput(tty))
	}

	m := &tui{api: clientFromEnv(), customer: managedBy()}
	if demo := demoMode(); demo != "" {
		m.api, m.customer = demoClient(demo), ""
		if demo == "managed" || demo == "reportsoff" {
			m.customer = "example"
		}
	}
	p := tea.NewProgram(m, opts...)
	m.collect = func() (*model.ScanResult, error) {
		return collect(exec, cfg, func(e progress.StepEvent) { p.Send(stepMsg(e)) }, m.api.fileRules, func(res *model.ScanResult, gaps []string) bool {
			p.Send(firstLookMsg{res, gaps})
			return true
		})
	}
	if _, err := p.Run(); err != nil && !errors.Is(err, tea.ErrInterrupted) {
		return err
	}
	if m.sent == sentYes {
		fmt.Println("Your full report: " + m.api.page)
	}
	if m.res == nil && m.phase == phProblem {
		return errScanFailed
	}
	if m.sent == sentNo {
		m.api.cancel()
	}
	return nil
}

func (m *tui) Init() tea.Cmd { return tea.Batch(m.scan(), tick()) }

func (m *tui) scan() tea.Cmd {
	m.enter(phScan)
	m.found, m.whole = map[string]found{}, false
	collect := m.collect
	return func() tea.Msg {
		res, err := collect()
		return scanDoneMsg{res, err}
	}
}

func tick() tea.Cmd {
	return tea.Tick(90*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m *tui) poll() tea.Cmd {
	api, attempt := m.api, m.attempt
	return tea.Tick(time.Second, func(time.Time) tea.Msg {
		s, err := api.state()
		return pollMsg{attempt, s, err}
	})
}

func (m *tui) enter(p phase) {
	m.phase, m.choice, m.flash, m.entered = p, 0, "", time.Now()
}

func (m *tui) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height

	case tickMsg:
		m.frame++
		return m, tick()

	case stepMsg:
		if msg.Kind == "found" {
			m.found[msg.Label] = found{msg.Count, msg.Min}
		}

	case firstLookMsg:
		m.res, m.gaps, m.sum = msg.res, msg.gaps, summarize(msg.res)
		m.enter(phBrowse)

	case scanDoneMsg:
		if msg.err != nil {
			return m.fail("The scan could not finish",
				"Something went wrong while reading this machine. Nothing was sent.",
				func() (tea.Model, tea.Cmd) { return m, m.scan() })
		}
		// The screens already show all they need, so only the data to send changes.
		m.res, m.whole = msg.res, true
		if m.phase == phFinish {
			return m.upload()
		}

	case readyMsg:
		if m.phase != phOpen || msg.attempt != m.attempt {
			return m, nil
		}
		if msg.err != nil {
			return m.fail("We could not reach your dashboard",
				m.notSent("Check your internet connection, then try again."), m.openReport)
		}
		m.api = msg.api
		openBrowser(m.api.page)
		m.enter(phWait)
		return m, m.poll()

	case pollMsg:
		if m.phase != phWait || msg.attempt != m.attempt {
			return m, nil
		}
		switch {
		case errors.Is(msg.err, errSessionGone) || msg.state.Status == statusCancelled:
			return m.fail("Sign-in did not finish",
				m.notSent("The sign-in page timed out or was closed. Try again to open a new one."), m.openReport)
		case msg.err == nil && msg.state.Status == statusClaimed:
			m.account = maskAccount(plain(msg.state.Account))
			m.enter(phConfirm)
			return m, nil
		case msg.err == nil && msg.state.Refused == refusedOff:
			api := m.api // the browser page is waiting too
			next, _ := m.fail("Your company has not turned this on",
				m.notSent("A StepSecurity admin at your company can turn on employee reports. You can keep looking through your results here."), m.openReport)
			return next, func() tea.Msg { api.cancel(); return nil }
		case msg.err == nil:
			m.refused = msg.state.Refused
		}
		return m, m.poll() // not signed in yet, or the page is reloading

	case uploadedMsg:
		if msg.err != nil {
			retry := m.upload
			if errors.Is(msg.err, errSessionGone) {
				retry = m.openReport
			}
			return m.fail("Your report may not be ready",
				"Something went wrong while your scan was being sent. Some or all of it may have arrived. Try again to finish.", retry)
		}
		m.sent = sentYes
		m.enter(phDone)

	case tea.KeyMsg:
		return m.key(msg.String())
	}
	return m, nil
}

func (m *tui) key(key string) (tea.Model, tea.Cmd) {
	if key == "q" {
		key = "esc"
	}
	if key == "ctrl+c" || key == "esc" && m.tooSmall() {
		return m, tea.Quit
	}
	if m.tooSmall() {
		return m, nil // never act on a screen the person cannot see
	}
	// A key pressed for the last screen must not answer this one.
	if key == "enter" && time.Since(m.entered) < 300*time.Millisecond {
		return m, nil
	}
	m.flash = ""

	switch m.phase {
	case phBrowse:
		return m.browseKey(key)
	case phWait:
		switch key {
		case "enter":
			openBrowser(m.api.page)
		case "esc":
			return m.back()
		}
	case phOpen, phFinish:
		if key == "esc" {
			return m.back()
		}
	case phScan, phSend:
		if key == "esc" {
			return m, tea.Quit
		}
	case phReport, phConfirm, phProblem, phDone:
		switch key {
		case "left", "right", "up", "down", "tab", "shift+tab":
			m.choice = 1 - m.choice
		case "esc":
			return m.back()
		case "enter":
			switch {
			case m.choice == 1:
				return m.back()
			case m.phase == phReport:
				return m.openReport()
			case m.phase == phConfirm:
				return m.upload()
			case m.phase == phProblem:
				return m.problem.retry()
			}
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m *tui) browseKey(key string) (tea.Model, tea.Cmd) {
	switch key {
	case "esc":
		return m, tea.Quit
	case "enter":
		if m.sent == sentYes {
			m.enter(phDone)
		} else {
			m.enter(phReport)
		}
	case "up", "down":
		m.move(key == "down")
	case " ", "pgdown":
		m.page()
	case "s", "S":
		m.flash = "The report could not be saved."
		if path, err := saveReport(markdown(m.res, m.gaps)); err == nil {
			m.flash = "Saved to " + tilde(path)
		}
	}
	return m, nil
}

// back leaves a panel for the results, or quits when there are none.
func (m *tui) back() (tea.Model, tea.Cmd) {
	if m.res == nil {
		return m, tea.Quit
	}
	m.attempt++
	cancelled := m.phase == phWait || m.phase == phConfirm || m.phase == phFinish
	m.enter(phBrowse)
	if m.sent != sentNo {
		return m, nil
	}
	m.flash = "Nothing was sent."
	if !cancelled {
		return m, nil
	}
	m.flash = "Your scan was not sent." // the server knows which machine asked
	api := m.api                        // the browser page is waiting too: tell it to stop
	return m, func() tea.Msg { api.cancel(); return nil }
}

// fail shows a failure. The second button always leads back.
func (m *tui) fail(title, text string, retry func() (tea.Model, tea.Cmd)) (tea.Model, tea.Cmd) {
	m.enter(phProblem)
	m.problem = problem{title, text, retry}
	return m, nil
}

// notSent starts an error text with "Your scan was not sent." only while that is true.
func (m *tui) notSent(text string) string {
	if m.sent == sentNo {
		return "Your scan was not sent. " + text
	}
	return text
}

// openReport handles "Sign in and open report": the consent to upload this scan
// once the person has signed in and confirmed the account here.
func (m *tui) openReport() (tea.Model, tea.Cmd) {
	if m.api == nil {
		return m.fail("The full report is not available here",
			"This version cannot connect to a dashboard. Nothing was sent. You can keep looking through your results.", m.openReport)
	}
	m.attempt++
	attempt, api := m.attempt, *m.api
	d := m.res.Device
	on := machine{Host: d.Hostname, Platform: d.Platform, Customer: m.customer, DeviceID: cmp.Or(d.DeviceID, d.SerialNumber)}
	m.refused = ""
	m.enter(phOpen)
	return m, func() tea.Msg {
		return readyMsg{attempt, &api, api.create(on)}
	}
}

// upload sends the scan. It is reached only after "Sign in and open report" was
// chosen here, the person signed in, and they confirmed the account here.
// It never sends part of a scan: a report with gaps would look better than the
// machine is. While the scan runs, it waits, and is called again at the end.
func (m *tui) upload() (tea.Model, tea.Cmd) {
	if !m.whole {
		m.enter(phFinish)
		return m, nil
	}
	m.enter(phSend)
	m.sent = sentMaybe
	api, res := m.api, m.res
	return m, func() tea.Msg { return uploadedMsg{api.upload(res)} }
}

// scanRow is one line of the scan screen. The rows are in scan order, so they
// fill from the top down.
type scanRow struct {
	what  string // the scanner's name for it, see progress.Logger.Found
	label string
	quiet bool // done is worth showing, the number is not
}

var scanRows = []scanRow{
	{what: "ides", label: labelIDEs},
	{what: "ai_tools", label: labelAITools},
	{what: "mcp_configs", label: labelMCP},
	{what: "ide_extensions", label: labelExtensions},
	{what: "runtimes", label: labelRuntimes},
	{what: "agent_skills", label: labelSkills},
	{what: "agent_plugins", label: labelPlugins},
	{what: "credentials", label: "Files that hold logins", quiet: true},
}

// found is one live count from the running scan.
type found struct {
	n   int
	min bool
}

// scanning is the row being worked on: the one after the last that finished.
func (m *tui) scanning() int {
	for i := len(scanRows) - 1; i >= 0; i-- {
		if _, ok := m.found[scanRows[i].what]; ok {
			return i + 1
		}
	}
	return 0
}

func openBrowser(url string) {
	if demoMode() != "" {
		return
	}
	var cmd *osexec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = osexec.Command("open", url) // #nosec G204 -- fixed program, address checked by trustedURL
	case "windows":
		cmd = osexec.Command("rundll32", "url.dll,FileProtocolHandler", url) // #nosec G204 -- fixed program, address checked by trustedURL
	default:
		cmd = osexec.Command("xdg-open", url) // #nosec G204 -- fixed program, address checked by trustedURL
	}
	winproc.HideWindow(cmd)
	_ = cmd.Start()
}
