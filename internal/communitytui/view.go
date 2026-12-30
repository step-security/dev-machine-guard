package communitytui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// The layout fits the terminal between these sizes. Below the minimum it asks
// for more room; above the maximum it stays centred, so lines stay short.
const (
	minWidth, minHeight = 56, 20
	maxWidth, maxHeight = 100, 28
)

var (
	brand   = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "#6D28D9", Dark: "#A78BFA"}).Bold(true)
	dim     = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "241", Dark: "247"})
	good    = lipgloss.NewStyle().Foreground(lipgloss.AdaptiveColor{Light: "28", Dark: "42"})
	bold    = lipgloss.NewStyle().Bold(true)
	codeBox = bold.Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.AdaptiveColor{Light: "#6D28D9", Dark: "#A78BFA"}).Padding(0, 3)
	button  = lipgloss.NewStyle().Background(lipgloss.Color("#7037F5")).Foreground(lipgloss.Color("231")).Bold(true)
)

var frames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func (m *tui) tooSmall() bool { return m.width < minWidth || m.height < minHeight }

// size is the drawing area inside the terminal.
func (m *tui) size() (w, h int) { return min(m.width, maxWidth), min(m.height, maxHeight) }

func (m *tui) View() string {
	if m.width == 0 {
		return "" // the size is not known yet
	}
	if m.tooSmall() {
		s := wrap("Please make this window bigger to see your results. Esc quits.", m.width)
		return strings.Join(s[:min(len(s), m.height)], "\n")
	}
	w, h := m.size()
	var body []string
	var help string
	switch m.phase {
	case phBrowse:
		body, help = m.browseView(w, h-2)
	default:
		body, help = m.panelView(w - 4)
		body = indent(squeeze(body, h-2), 2)
	}
	if m.flash != "" {
		// The keys come back with the next key press when there is no room for both.
		if flash := good.Render(m.flash); ansi.StringWidth(flash+help)+3 > w {
			help = flash
		} else {
			help = flash + "  " + help
		}
	}

	lines := append([]string{spread(" "+brand.Render("StepSecurity")+" Dev Machine Guard", dim.Render(ansi.Truncate(m.sum.Host, 20, "…"))+" ", w)}, body...)
	for len(lines) < h-1 {
		lines = append(lines, "")
	}
	lines = append(lines[:h-1], " "+help)
	for i, l := range lines {
		lines[i] = ansi.Truncate(l, w, "…")
	}
	screen := lipgloss.NewStyle().Width(w).Render(strings.Join(lines, "\n"))
	screen = lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, screen)
	if plainSymbols() {
		return toASCII(screen)
	}
	return screen
}

// --- the explorer ---

func (m *tui) browseView(w, h int) (lines []string, help string) {
	lines = []string{"", "  " + bold.Render("Here is what we found on this machine."), ""}

	left, right := m.leftPane(), m.detail()
	rows := m.paneHeight()
	first := max(0, m.cur-rows+1)
	left = left[first:]
	shown, more := window(right, m.off, rows)
	for i := range rows {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(shown) {
			r = shown[i].text
		} else if i == rows-1 && more > 0 {
			r = brand.Render(fmt.Sprintf("%d more, press Space", more))
		}
		lines = append(lines, spread(l, "", leftWidth)+dim.Render(" │ ")+r)
	}
	lines = append(lines, "")
	lines = append(lines, m.reportBox(w)...)

	help = hint("↑↓", "look around") + "   "
	if m.long() {
		help += hint("Space", "more") + "   "
	}
	return lines, help + hint("S", "save") + "   " + hint("Esc", "quit")
}

const leftWidth = 27

// paneHeight is what is left after the header, title, report box and help.
func (m *tui) paneHeight() int {
	_, h := m.size()
	return h - 10
}

func (m *tui) leftPane() (out []string) {
	entry := func(i int, label, count string) {
		s := spread("   "+label, count, leftWidth)
		if i == m.cur {
			s = brand.Render(spread(" ▸ "+label, count, leftWidth))
		}
		out = append(out, s)
	}
	for i, c := range m.sum.Categories {
		entry(i, c.Label, c.count())
	}
	return out
}

// line is one line of the detail pane. item marks a line that starts a file or
// a row, so "more" counts things, not lines.
type line struct {
	text string
	item bool
}

// detail is everything there is to say about the chosen entry.
func (m *tui) detail() (out []line) {
	w, _ := m.size()
	w -= leftWidth + 5
	text := func(s string, st lipgloss.Style) {
		for _, l := range wrap(s, w) {
			out = append(out, line{text: st.Render(l)})
		}
	}
	if len(m.sum.Categories) == 0 {
		text("No developer tools were found.", dim)
		return out
	}
	c := m.sum.Categories[m.cur]
	text(c.About, dim)
	out = append(out, line{})
	if len(c.Rows) == 0 {
		text(c.count()+" on this machine", bold)
		return out
	}
	return append(out, rowLines(c.Rows, w)...)
}

// rowLines lays rows out in columns. When space is short, trailing notes are
// left out and paths move to a line of their own, so names stay readable.
func rowLines(rows []row, w int) (out []line) {
	var name, path int
	var notes []int // width of each note column
	for _, r := range rows {
		name = max(name, ansi.StringWidth(r.Name))
		path = max(path, ansi.StringWidth(r.Path))
		for i, n := range r.Notes {
			if i == len(notes) {
				notes = append(notes, 0)
			}
			notes[i] = max(notes[i], ansi.StringWidth(n))
		}
	}
	name = min(name, w)
	used := name
	for i, n := range notes {
		if used+2+n > w {
			notes = notes[:i]
			break
		}
		used += 2 + n
	}
	inline := used+2+path <= w
	for _, r := range rows {
		s := spread(ansi.Truncate(r.Name, name, "…"), "", name)
		for i, n := range notes {
			s += "  " + dim.Render(spread(r.Notes[i], "", n))
		}
		if inline {
			s += "  " + dim.Render(r.Path)
		}
		out = append(out, line{s, true})
		if !inline && r.Path != "" {
			for _, l := range strings.Split(ansi.Hardwrap(r.Path, w-2, true), "\n") {
				out = append(out, line{text: "  " + dim.Render(l)})
			}
		}
	}
	return out
}

// window cuts the visible part of the detail pane. When something is hidden
// below, the last row is left free for "↓ n more".
func window(all []line, off, h int) (shown []line, more int) {
	off = min(off, max(0, len(all)-h))
	end := len(all)
	if end-off > h {
		end = off + h - 1
	}
	for _, l := range all[end:] {
		if l.item {
			more++
		}
	}
	return all[off:end], more
}

// move goes to the next or previous entry of the list on the left.
func (m *tui) move(down bool) {
	if down && m.cur < len(m.sum.Categories)-1 {
		m.cur, m.off = m.cur+1, 0
	} else if !down && m.cur > 0 {
		m.cur, m.off = m.cur-1, 0
	}
}

// long reports whether the detail pane holds more than it can show.
func (m *tui) long() bool { return len(m.detail()) > m.paneHeight() }

// page shows the next part of a long detail pane, and starts again after the end.
func (m *tui) page() {
	h := m.paneHeight()
	last := max(0, len(m.detail())-h)
	if m.off >= last {
		m.off = 0
		return
	}
	m.off = min(m.off+h-1, last)
}

// reportBox is the only box on the screen, and the one place that leads to the
// full report. This screen lists what is installed; the box says what the
// report adds to that.
func (m *tui) reportBox(w int) []string {
	title, cta := "Are any of your packages part of a known attack?", " Enter: open report "
	a, b := "Sign in for your full report.", "Recommendations, known IoCs and a security score."
	if w >= 74 {
		b = "It checks for known attacks (IoCs) and gives you recommendations."
	}
	if m.sent == sentYes {
		title, cta, a, b = "Your full report is ready", " Enter: show link ", "It is open in your browser.", ""
	}
	inner := w - 6
	edge := func(s string) string { return brand.Render(s) }
	return []string{
		" " + edge("╭─ "+title+" "+strings.Repeat("─", inner-ansi.StringWidth(title)-1)+"╮"),
		" " + edge("│") + " " + spread(bold.Render(a), button.Render(cta), inner) + " " + edge("│"),
		" " + edge("│") + " " + spread(b, "", inner) + " " + edge("│"),
		" " + edge("╰"+strings.Repeat("─", inner+2)+"╯"),
	}
}

// --- the other screens ---

func (m *tui) panelView(w int) (out []string, help string) {
	add := func(s string) { out = append(out, wrap(s, w)...) }
	title := func(s string) { out = append(out, "", "", brand.Render(s), "") }
	choose := func(a, b string) {
		out = append(out, "", m.button(0, a)+"  "+m.button(1, b))
		help = hint("←→", "choose") + "   " + hint("Enter", "select") + "   " + hint("Esc", "back")
	}
	spin := brand.Render(frames[m.frame%len(frames)])

	switch m.phase {
	case phScan:
		title("Checking this machine")
		at := m.scanning()
		for i, r := range scanRows {
			f, ok := m.found[r.what]
			switch {
			case ok && r.quiet:
				out = append(out, good.Render("✓")+" "+r.label)
			case ok:
				out = append(out, good.Render("✓")+" "+spread(r.label, bold.Render(atLeast(f.n, f.min)), leftWidth-3))
			case i == at:
				out = append(out, spin+" "+r.label)
			case i > at:
				out = append(out, dim.Render("· "+r.label))
			} // an earlier row with no count was skipped: leave it out
		}
		help = hint("Esc", "quit")

	case phReport:
		title("Get your full report")
		bullet := func(s string) {
			for i, l := range wrap(s, w-2) {
				out = append(out, []string{"• ", "  "}[min(i, 1)]+l)
			}
		}
		bullet("Whether any of your packages, extensions or files match a known attack (IoCs)")
		bullet("Recommendations: what to fix first, step by step, also for your AI agent")
		bullet("Your security score, and how it improves")
		out = append(out, "", bold.Render("What is sent"))
		add("After you sign in and type a code, this scan goes to your private report: device details, what was found, and file locations. The serial number is used to recognize this machine.")
		if m.customer != "" {
			add("Your company manages this machine. The report is private to the account that you sign in with.")
		}
		choose("Sign in and open report", "Not now")
		out = append(out, "", dim.Render(`"Not now" sends nothing.`))

	case phOpen:
		if m.api.web != nil || !m.opens() {
			title("Getting your code")
		} else {
			title("Opening your browser")
		}
		out = append(out, spin+" One moment")
		help = hint("Esc", "cancel")

	case phWait:
		title("Type this code in your browser")
		box := strings.Split(codeBox.Render(m.api.code), "\n")
		switch {
		case m.copied:
			box[1] += "  " + good.Render("✓ Copied")
		case canCopy():
			box[1] += "  " + button.Render(" C ") + " Copy"
		}
		out = append(out, box...)
		open := "open the page again"
		address := strings.Split(ansi.Hardwrap(m.api.page, w, true), "\n")
		switch {
		case m.api.linked && m.opens():
			add("Go back to the page where you copied the command. It is waiting for this code. If you closed it, press Enter.")
			open, address = "open the page", nil
		case m.api.linked:
			add("Go back to the page where you copied the command. It is waiting for this code. If you closed it, go to:")
		case m.opens():
			add("Sign in first. If the page did not open, go to:")
		default:
			add("To sign in, open this address in a browser, here or on another machine:")
		}
		out = append(out, address...)
		out = append(out, "", spin+" Waiting for the code", "")
		if m.sent == sentNo {
			add("Your scan is not sent yet. Esc cancels.")
		} else {
			add("Esc cancels.")
		}
		help = hint("Esc", "cancel")
		if m.opens() {
			help = hint("Enter", open) + "   " + help
		}

	case phFinish:
		title("Almost there")
		out = append(out, spin+" Finishing your scan", "")
		add("Your report opens as soon as the last checks are done, so nothing is missing from it.")
		help = hint("Esc", "cancel")

	case phSend:
		title("Sending your scan")
		out = append(out, spin+" This takes a few seconds", "")
		add("Keep this window open until it is done.")
		help = hint("Esc", "quit")

	case phDone:
		title("✓ Your report is in your browser")
		add("You can close this now. Only " + m.account + " can see the report.")
		out = append(out, "")
		out = append(out, strings.Split(ansi.Hardwrap(m.api.page, w, true), "\n")...)
		choose("Close", "Back to results")

	case phProblem:
		title(m.problem.title)
		add(m.problem.text)
		if m.res == nil {
			choose("Try again", "Quit")
			help = hint("←→", "choose") + "   " + hint("Enter", "select") + "   " + hint("Esc", "quit")
		} else {
			choose("Try again", "Back to results")
		}
	}
	return out, help
}

// squeeze drops empty lines from the top until the text fits in h lines, so that
// a small window does not cut off the buttons.
func squeeze(lines []string, h int) []string {
	for len(lines) > h {
		i := slices.Index(lines, "")
		if i < 0 {
			break
		}
		lines = slices.Delete(lines, i, i+1)
	}
	return lines
}

// button marks the chosen button with an arrow too, so it does not rest on colour.
func (m *tui) button(i int, label string) string {
	if m.choice == i {
		return button.Render(" ▸ " + label + " ")
	}
	return "   " + label + " "
}

func hint(key, does string) string { return bold.Render(key) + " " + dim.Render(does) }

func wrap(s string, w int) []string { return strings.Split(ansi.Wrap(s, max(1, w), ""), "\n") }

func indent(lines []string, n int) []string {
	for i, l := range lines {
		lines[i] = strings.Repeat(" ", n) + l
	}
	return lines
}

// spread puts a on the left and b on the right of a line w cells wide.
func spread(a, b string, w int) string {
	return a + strings.Repeat(" ", max(0, w-ansi.StringWidth(a)-ansi.StringWidth(b))) + b
}
