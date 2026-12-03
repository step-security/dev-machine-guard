package cli

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The MSI's FIREWALLSEED condition must treat INSTALLONDEVICEFIREWALL the
// way configure --install-on-device-firewall does (strconv.ParseBool): the
// true set turns the bundle on, only the false set turns a remembered choice
// off, and any value configure rejects keeps the remembered choice (so a
// repair with a typo never drops the firewall zip of an enabled host).
func TestMSIFirewallSeedConditionMatchesParseBool(t *testing.T) {
	b, err := os.ReadFile("../../packaging/windows/Product.wxs")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<SetProperty Id="FIREWALLSEED".*?Condition="([^"]*)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no FIREWALLSEED SetProperty in Product.wxs")
	}
	cond := strings.ReplaceAll(string(m[1]), "&quot;", `"`)
	on, rest, ok := strings.Cut(cond, " OR (FIREWALLREMEMBERED=\"1\" AND NOT (")
	if !ok || !strings.HasSuffix(rest, "))") {
		t.Fatalf("condition is not <true values> OR (remembered AND NOT (<false values>)): %s", cond)
	}
	values := func(expr string) []string {
		var vs []string
		for _, term := range strings.Split(expr, " OR ") {
			mm := regexp.MustCompile(`^INSTALLONDEVICEFIREWALL="([^"]*)"$`).FindStringSubmatch(term)
			if mm == nil {
				t.Fatalf("unexpected term %q (only exact, case-sensitive comparisons)", term)
			}
			vs = append(vs, mm[1])
		}
		slices.Sort(vs)
		return vs
	}
	// strconv.ParseBool's accepted literals.
	wantOn := []string{"1", "T", "TRUE", "True", "t", "true"}
	wantOff := []string{"0", "F", "FALSE", "False", "f", "false"}
	if got := values(on); !slices.Equal(got, wantOn) {
		t.Errorf("true set %q, want %q", got, wantOn)
	}
	if got := values(strings.TrimSuffix(rest, "))")); !slices.Equal(got, wantOff) {
		t.Errorf("false set %q, want %q", got, wantOff)
	}
	for _, v := range wantOn {
		if b, err := strconv.ParseBool(v); err != nil || !b {
			t.Errorf("ParseBool(%q) = %v, %v", v, b, err)
		}
	}
	for _, v := range wantOff {
		if b, err := strconv.ParseBool(v); err != nil || b {
			t.Errorf("ParseBool(%q) = %v, %v", v, b, err)
		}
	}
	// And configure rejects what neither set holds.
	if _, err := Parse([]string{"configure", "--install-on-device-firewall=maybe"}); err == nil {
		t.Error("configure accepted maybe")
	}
}
