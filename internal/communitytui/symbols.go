package communitytui

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// toPlain changes a screen to the signs that a plainSymbols terminal can show.
var toPlain = toASCII

var asciiFor = map[rune]string{
	'✓': "+", '▸': ">", '•': "-", '·': ".", '…': "*", '←': "<", '→': ">", '↑': "^", '↓': "v",
	'│': "|", '─': "-", '╭': "+", '╮': "+", '╰': "+", '╯': "+",
	'⠋': "|", '⠙': "/", '⠹': "-", '⠸': "\\", '⠼': "|", '⠴': "/", '⠦': "-", '⠧': "\\", '⠇': "/", '⠏': "-",
}

// toASCII is a screen for a terminal that shows only ASCII. Each sign keeps its
// width, so the lines stay straight. Other text, such as a name in another
// script, becomes question marks.
func toASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
		} else if a, ok := asciiFor[r]; ok {
			b.WriteString(a)
		} else {
			b.WriteString(strings.Repeat("?", ansi.StringWidth(string(r))))
		}
	}
	return b.String()
}
