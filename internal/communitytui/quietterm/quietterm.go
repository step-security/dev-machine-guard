// Package quietterm stops Bubble Tea from asking the terminal for its colours
// when the command is not "tui". Bubble Tea asks in an init function, so every
// command would print an escape sequence and, in a terminal that does not
// answer, wait 5 seconds.
//
// It must import only small standard packages. Go then initialises it before Bubble Tea, which waits
// for golang.org/x/sys: packages that are ready go in the order of their paths.
package quietterm

import (
	"os"
	"slices"
)

var restore = func() {}

func init() {
	if slices.Contains(os.Args[1:], "tui") {
		return
	}
	term, ok := os.LookupEnv("TERM")
	if os.Setenv("TERM", "dumb") != nil { // no question is asked of a dumb terminal
		return
	}
	restore = func() {
		if ok {
			_ = os.Setenv("TERM", term)
		} else {
			_ = os.Unsetenv("TERM")
		}
	}
}

// Restore puts TERM back. main calls it first, before it starts any program.
func Restore() { restore() }
