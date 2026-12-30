package communitytui

import (
	"fmt"
	"testing"
)

// A truncated skill scan is a minimum: it shows as a round number with a plus.
func TestCountMinimum(t *testing.T) {
	for n, want := range map[int]string{911: "900+", 57: "50+", 7: "7+"} {
		if got := (category{N: n, Min: true}).count(); got != want {
			t.Errorf("%d = %q, want %q", n, got, want)
		}
	}
	for _, c := range summarize(demoResult()).Categories {
		if c.Label == "Agent skills" && !c.Min {
			t.Error("a truncated skill scan must mark its count as a minimum")
		}
	}
}

func TestPlainRemovesControlCharacters(t *testing.T) {
	if got := plain("a\x1b[2Jb\r\nc"); got != "a[2Jbc" {
		t.Errorf("got %q", got)
	}
}

func TestFoldCopies(t *testing.T) {
	got := foldCopies([]row{{Name: "b", Notes: []string{"X"}}, {Name: "a", Notes: []string{"X"}}, {Name: "b", Notes: []string{"X"}}, {Name: "b", Notes: []string{"Y"}}})
	want := "[{a [X ] } {b [X 2 copies] } {b [Y ] }]"
	if s := fmt.Sprint(got); s != want {
		t.Errorf("got %s, want %s", s, want)
	}
}
