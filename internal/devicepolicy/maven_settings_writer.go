package devicepolicy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
)

const (
	mavenBackupPrefix = ".dmg-java-maven-"
	mavenUsername     = "step-security"
	// mavenFreshSettings seeds a settings.xml that does not exist yet.
	mavenFreshSettings = "<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">\n</settings>\n"
)

var (
	mavenSettingsRelative = filepath.Join(".m2", "settings.xml")
	// The exported MDM scripts take the same lock, so DMG and a script never
	// edit settings.xml at the same time.
	mavenLockRelative = filepath.Join(".m2", ".stepsecurity-java-maven.lock")

	mavenMirrorOfToken = regexp.MustCompile(`^!?(\*|external:\*|external:http:\*|[A-Za-z0-9_.-]+)$`)
	mavenLayoutToken   = regexp.MustCompile(`^!?(\*|[A-Za-z0-9_.-]+)$`)

	errMavenUnlocked = errors.New("maven settings: edit requires the settings lock")
)

// MavenObserved is the secret-free state of one lane's mirror and server.
type MavenObserved struct {
	RegistryStatus  string `json:"registry_status"`
	ConfigStatus    string `json:"config_status"`
	AuthTokenStatus string `json:"auth_token_status"`
}

var mavenAllMatch = MavenObserved{authTokenMatch, authTokenMatch, authTokenMatch}

// mavenRefusal is the fixed reason a settings.xml cannot be edited.
type mavenRefusal string

func (r mavenRefusal) Error() string { return "maven settings: refused: " + string(r) }

// mavenPair is the mirror and server values one lane owns.
type mavenPair struct{ id, url, password string }

// MavenSettingsWriter owns one mirror and server pair, between DMG markers, in
// the target user's ~/.m2/settings.xml.
type MavenSettingsWriter struct {
	file     *secureuserfile.File
	lockFile *secureuserfile.File
	want     mavenPair // id is chosen per write
	locked   bool
}

func newMavenSettingsWriter(home *secureuserfile.Home, registryURL, password string) (*MavenSettingsWriter, error) {
	file, err := home.Open(mavenSettingsRelative, mavenBackupPrefix, configaudit.MavenSettingsMaxBytes)
	if err != nil {
		return nil, err
	}
	lockFile, err := home.Open(mavenLockRelative, ".dmg-lock-", secureuserfile.MaxBytes)
	if err != nil {
		return nil, err
	}
	file.SharedWithOtherWriters()
	lockFile.SharedWithOtherWriters()
	return &MavenSettingsWriter{
		file: file, lockFile: lockFile,
		want: mavenPair{url: registryURL, password: password},
	}, nil
}

func newMavenOwnedID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	return "stepsecurity-" + hex.EncodeToString(b[:])
}

func (w *MavenSettingsWriter) Location() string { return w.file.Location() }

// lock takes the settings lock and removes temporary files an interrupted
// writer left behind. It refuses where the filesystem cannot lock, because an
// unlocked edit could interleave with a script's.
func (w *MavenSettingsWriter) lock() (release func(), err error) {
	if !stateLockSupported {
		return nil, errors.New("maven settings: file locking is not supported here")
	}
	deadline := time.Now().Add(stateLockWait)
	f, err := w.lockFile.OpenLock()
	for err != nil && lockOpenBusy(err) && time.Now().Before(deadline) {
		time.Sleep(stateLockRetryDelay)
		f, err = w.lockFile.OpenLock()
	}
	if err != nil {
		return nil, fmt.Errorf("maven settings: open lock: %w", err)
	}
	unlock, err := waitForStateLock(f, w.lockFile.Location(), stateLockWait)
	if err != nil {
		return nil, fmt.Errorf("maven settings: %w", err)
	}
	w.locked = true
	release = func() {
		w.locked = false
		unlock()
	}
	if err := w.file.PurgeTemps(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// read returns the current bytes. A missing ~/.m2 reads as a missing file and
// creates nothing.
func (w *MavenSettingsWriter) read() ([]byte, bool, error) {
	present, err := w.file.ParentPresent()
	if err != nil || !present {
		return nil, false, err
	}
	data, existed, _, err := w.file.Read()
	return data, existed, err
}

// mavenView is one read of settings.xml.
type mavenView struct {
	existed bool
	layout  *configaudit.MavenSettingsLayout // nil when missing or refused before layout
	refusal string
}

func (w *MavenSettingsWriter) view() (mavenView, error) {
	data, existed, err := w.read()
	if err != nil || !existed {
		return mavenView{}, err
	}
	layout, refusal := configaudit.ScanMavenSettings(data)
	return mavenView{existed: true, layout: layout, refusal: refusal}, nil
}

var mavenUnreadable = MavenObserved{authTokenUnreadable, authTokenUnreadable, authTokenUnreadable}

// observe compares lane's pair in v with the policy.
func (w *MavenSettingsWriter) observe(v mavenView, lane string) MavenObserved {
	return v.observe(lane, w.want, func() (bool, error) { return w.file.MetadataSecure(secureuserfile.FileMode) })
}

// observe compares lane's pair with want; secure checks the file's owner and
// permissions.
func (v mavenView) observe(lane string, want mavenPair, secure func() (bool, error)) MavenObserved {
	if !v.existed {
		return MavenObserved{authTokenAbsent, authTokenAbsent, authTokenAbsent}
	}
	if v.layout == nil {
		return mavenUnreadable
	}
	compare := func(e *configaudit.MavenElement, fields map[string]string) string {
		if e == nil {
			return authTokenAbsent
		}
		for name, value := range fields {
			if e.Fields[name] != value {
				return authTokenMismatch
			}
		}
		return authTokenMatch
	}
	mirror, server, present := v.layout.Lane(lane)
	o := MavenObserved{
		RegistryStatus:  compare(mirror, map[string]string{"url": want.url, "mirrorOf": "central"}),
		ConfigStatus:    authTokenAbsent,
		AuthTokenStatus: compare(server, map[string]string{"username": mavenUsername, "password": want.password}),
	}
	if !present {
		return o
	}
	o.ConfigStatus = authTokenMismatch
	id := v.layout.OwnedID(lane)
	if mavenConflict(v.layout, lane, want.url) != "" || id == "" || compare(mirror, map[string]string{"id": id}) != authTokenMatch || compare(server, map[string]string{"id": id}) != authTokenMatch {
		return o
	}
	switch ok, err := secure(); {
	case err != nil:
		o.ConfigStatus = authTokenUnreadable
	case ok:
		o.ConfigStatus = authTokenMatch
	}
	return o
}

// Read surfaces only a file that cannot be read or scanned; Converged and
// Write decide everything else.
func (w *MavenSettingsWriter) Read() (string, bool, error) {
	v, err := w.view()
	if err == nil && v.existed && v.layout == nil {
		err = mavenRefusal(v.refusal)
	}
	return "", false, err
}

// Converged reports whether the DMG pair is complete, matches the policy, and
// nothing else in the file conflicts with it.
func (w *MavenSettingsWriter) Converged(string) (bool, error) {
	v, err := w.view()
	return err == nil && w.observe(v, configaudit.MavenLaneDMG) == mavenAllMatch, err
}

// Write sets the DMG pair from the bytes read under the lock and returns
// expected once the committed file verifies.
func (w *MavenSettingsWriter) Write(expected string) (string, error) {
	want := w.want
	want.id = newMavenOwnedID()
	if _, err := w.apply(func(data []byte, existed bool) ([]byte, error) {
		if !existed {
			data = []byte(mavenFreshSettings)
		}
		return mavenRemediate(data, configaudit.MavenLaneDMG, want)
	}); err != nil {
		return "", err
	}
	if ok, err := w.Converged(expected); err != nil || !ok {
		return "", err
	}
	return expected, nil
}

// Clear removes the DMG pair and every backup. Without the lock it only
// confirms that there is nothing to remove.
func (w *MavenSettingsWriter) Clear() (bool, error) {
	if !w.locked {
		needed, err := w.clearNeeded()
		if err != nil || !needed {
			return false, err
		}
		return false, errMavenUnlocked
	}
	changed, err := w.apply(func(data []byte, existed bool) ([]byte, error) {
		if !existed {
			return nil, nil
		}
		out, err := mavenUninstall(data, configaudit.MavenLaneDMG)
		if err != nil || bytes.Equal(out, data) {
			return nil, err
		}
		return out, nil
	})
	if err != nil {
		return false, err
	}
	return changed, w.file.PurgeBackups()
}

// clearNeeded inspects, without changing anything, whether a clear has to edit
// settings.xml or remove scratch files. It refuses a file holding a marker it
// cannot verify, even one whose spelling was edited, so the clear keeps its
// state and retries. An intact pair of the other lane alone needs nothing.
func (w *MavenSettingsWriter) clearNeeded() (bool, error) {
	present, err := w.file.ParentPresent()
	if err != nil || !present {
		return false, err
	}
	data, existed, _, err := w.file.Read()
	if err != nil {
		return false, err
	}
	if existed && configaudit.MavenMentionsMarker(data) {
		out, err := mavenUninstall(data, configaudit.MavenLaneDMG)
		if err != nil || !bytes.Equal(out, data) {
			return err == nil, err
		}
	}
	return w.file.HasScratch()
}

// apply plans an edit from the bytes read under the lock and commits it only
// while the file still holds those bytes, replanning once when it changed.
// Developer tools do not take the lock. A nil plan means nothing to write.
func (w *MavenSettingsWriter) apply(plan func(data []byte, existed bool) ([]byte, error)) (bool, error) {
	if !w.locked {
		return false, errMavenUnlocked
	}
	data, existed, err := w.read()
	for attempt := 0; err == nil; attempt++ {
		var out []byte
		if out, err = plan(data, existed); err != nil || out == nil {
			return false, err
		}
		committed, cerr := w.file.CommitIfUnchanged(data, existed, out, secureuserfile.FileMode)
		if committed || cerr != nil {
			return true, cerr
		}
		if attempt > 0 {
			return false, errors.New("maven settings: file kept changing during the edit")
		}
		data, existed, err = w.read()
	}
	return false, err
}

func (w *MavenSettingsWriter) RestoreSnapshot() error { return w.file.RestoreSnapshot() }

// mavenLaneConflict refuses a file with both lanes, and reports one owned only
// by the other lane.
func mavenLaneConflict(layout *configaudit.MavenSettingsLayout, lane string) string {
	otherLane := configaudit.MavenLaneDMG
	if lane == configaudit.MavenLaneDMG {
		otherLane = configaudit.MavenLaneMDM
	}
	_, _, own := layout.Lane(lane)
	_, _, other := layout.Lane(otherLane)
	switch {
	case own && other:
		return "both_lanes"
	case other:
		return "opposite_lane"
	}
	return ""
}

// mavenPairIntact reports whether lane's verified markers hold both elements
// under one managed ID and nothing else in the file contests the route.
func mavenPairIntact(layout *configaudit.MavenSettingsLayout, lane, registryURL string) bool {
	if layout == nil || mavenConflict(layout, lane, registryURL) != "" || layout.OwnedID(lane) == "" {
		return false
	}
	mirror, server, _ := layout.Lane(lane)
	return mirror != nil && server != nil
}

// mavenConflict returns why lane cannot own the Maven Central route in this
// layout, or "" when it can.
func mavenConflict(layout *configaudit.MavenSettingsLayout, lane, registryURL string) string {
	if layout.Refusal != "" {
		return layout.Refusal
	}
	if c := mavenLaneConflict(layout, lane); c != "" {
		return c
	}
	id := layout.OwnedID(lane)
	for _, container := range []*configaudit.MavenContainer{layout.Mirrors, layout.Servers} {
		if container == nil {
			continue
		}
		for _, e := range container.Elements {
			switch {
			case e.Lane != "":
			case id != "" && e.Fields["id"] == id:
				return "duplicate_id"
			case container != layout.Mirrors:
			case strings.TrimSuffix(e.Fields["url"], "/") == strings.TrimSuffix(registryURL, "/"):
				return "central_conflict"
			default:
				if matches, known := mavenMirrorsCentral(e.Fields); !known {
					return "selector"
				} else if matches {
					return "central_conflict"
				}
			}
		}
	}
	return ""
}

// mavenMirrorsCentral applies Maven's mirrorOf and mirrorOfLayouts selection
// to Maven Central, the HTTPS default-layout repository named central. A
// blocked mirror still counts. known is false for an expression this cannot
// decide, such as one Maven would interpolate.
func mavenMirrorsCentral(fields map[string]string) (matches, known bool) {
	byID, known := mavenSelect(fields["mirrorOf"], "central", mavenMirrorOfToken, true)
	if !known {
		return false, false
	}
	layouts, ok := fields["mirrorOfLayouts"]
	switch {
	case !ok:
		layouts = "default,legacy"
	case layouts == "":
		layouts = "*"
	}
	byLayout, known := mavenSelect(layouts, "default", mavenLayoutToken, false)
	return byID && byLayout, known
}

// mavenSelect evaluates a comma-separated Maven selector the way Maven does:
// an exact name or !name ends the scan, and * or external:* match unless a
// later !name excludes. Maven trims mirrorOf tokens but not layout tokens.
func mavenSelect(pattern, name string, token *regexp.Regexp, trim bool) (matches, known bool) {
	if pattern == "*" || pattern == name {
		return true, true
	}
	tokens := strings.Split(pattern, ",")
	for i := range tokens {
		if trim {
			tokens[i] = strings.TrimSpace(tokens[i])
		}
		if !token.MatchString(tokens[i]) {
			return false, false
		}
	}
	for _, t := range tokens {
		switch t {
		case "!" + name:
			return false, true
		case name:
			return true, true
		case "*", "external:*":
			matches = true
		}
	}
	return matches, true
}

// mavenRemediate sets lane's mirror and server to want, keeping the lane's
// existing ID; want.id is used only when the lane owns none.
func mavenRemediate(raw []byte, lane string, want mavenPair) ([]byte, error) {
	layout, refusal := configaudit.ScanMavenSettings(raw)
	if layout == nil {
		return nil, mavenRefusal(refusal)
	}
	if c := mavenConflict(layout, lane, want.url); c != "" {
		return nil, mavenRefusal(c)
	}
	if id := layout.OwnedID(lane); id != "" {
		want.id = id
	}
	out := raw
	for _, kind := range []string{"mirror", "server"} {
		var err error
		if out, err = mavenSpliceLane(out, lane, kind, &want); err != nil {
			return nil, err
		}
	}
	v := mavenView{existed: true}
	if v.layout, v.refusal = configaudit.ScanMavenSettings(out); v.layout == nil {
		return nil, mavenRefusal(v.refusal)
	}
	if v.observe(lane, want, func() (bool, error) { return true, nil }) != mavenAllMatch {
		return nil, errors.New("maven settings: edited pair did not verify")
	}
	return out, nil
}

// mavenUninstall removes lane's markers and what they enclose. Containers stay.
func mavenUninstall(raw []byte, lane string) ([]byte, error) {
	layout, refusal := configaudit.ScanMavenSettings(raw)
	if layout == nil || layout.Refusal != "" {
		return nil, mavenRefusal(refusal)
	}
	if c := mavenLaneConflict(layout, lane); c == "both_lanes" {
		return nil, mavenRefusal(c)
	}
	out := raw
	for _, kind := range []string{"mirror", "server"} {
		var err error
		if out, err = mavenSpliceLane(out, lane, kind, nil); err != nil {
			return nil, err
		}
	}
	if layout, refusal = configaudit.ScanMavenSettings(out); layout == nil || refusal != "" {
		return nil, mavenRefusal(refusal)
	}
	if _, _, present := layout.Lane(lane); present {
		return nil, errors.New("maven settings: removed pair did not verify")
	}
	return out, nil
}

// mavenSpliceLane writes lane's kind element (mirror or server) between its
// markers, or removes the markers and their content when want is nil. It
// first expands a self-closing root or container and creates a missing
// container, rescanning after each change.
func mavenSpliceLane(raw []byte, lane, kind string, want *mavenPair) ([]byte, error) {
	// Callers check the input and verify the result; between the two edits the
	// lane is half written, so only the offsets matter here.
	layout, refusal := configaudit.ScanMavenSettings(raw)
	if layout == nil {
		return nil, mavenRefusal(refusal)
	}
	container := layout.Mirrors
	if kind == "server" {
		container = layout.Servers
	}
	var span *configaudit.MavenOwnedSpan
	if container != nil {
		span = container.Owned[lane]
	}
	nl := pipNewline(raw)
	switch {
	case want == nil && span == nil:
		return raw, nil
	case want == nil:
		return mavenCut(raw, span.Start, span.End), nil
	case layout.Root.SelfClosing():
		return mavenSpliceLane(mavenExpand(raw, layout.Root, "settings"), lane, kind, want)
	case container == nil:
		name := mavenQName(layout.Root.Prefix, kind+"s")
		return mavenSpliceLane(mavenInsert(raw, layout.Root, nl, "<"+name+">", "</"+name+">"), lane, kind, want)
	case container.Tag.SelfClosing():
		return mavenSpliceLane(mavenExpand(raw, container.Tag, kind+"s"), lane, kind, want)
	}
	lines := mavenBlock(lane, kind, container.Tag.Prefix, *want)
	if span == nil {
		return mavenInsert(raw, container.Tag, nl, lines...), nil
	}
	indent := mavenIndent(raw, container.Tag.Start) + "  "
	return mavenReplace(raw, span.Start, span.End, strings.Join(lines, nl+indent)), nil
}

// mavenBlock renders lane's marked kind element, one line per entry.
func mavenBlock(lane, kind, prefix string, want mavenPair) []string {
	fields := [][2]string{{"id", want.id}, {"url", want.url}, {"mirrorOf", "central"}}
	if kind == "server" {
		fields = [][2]string{{"id", want.id}, {"username", mavenUsername}, {"password", want.password}}
	}
	lines := []string{configaudit.MavenMarker(lane, kind, "begin"), "<" + mavenQName(prefix, kind) + ">"}
	for _, f := range fields {
		var text strings.Builder
		_ = xml.EscapeText(&text, []byte(f[1]))
		name := mavenQName(prefix, f[0])
		lines = append(lines, "  <"+name+">"+text.String()+"</"+name+">")
	}
	return append(lines, "</"+mavenQName(prefix, kind)+">", configaudit.MavenMarker(lane, kind, "end"))
}

func mavenQName(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

// mavenExpand rewrites a self-closing <name/> as <name></name>.
func mavenExpand(raw []byte, tag configaudit.MavenTag, local string) []byte {
	return mavenReplace(raw, tag.StartEnd-len("/>"), tag.StartEnd, "></"+mavenQName(tag.Prefix, local)+">")
}

// mavenInsert adds lines, one indent level inside parent, before parent's end
// tag.
func mavenInsert(raw []byte, parent configaudit.MavenTag, nl string, lines ...string) []byte {
	outer := mavenIndent(raw, parent.Start)
	inner := outer + "  "
	text := inner + strings.Join(lines, nl+inner) + nl
	at := parent.EndStart
	if start, ok := mavenLineStart(raw, at); ok {
		at = start
	} else {
		text = nl + text + outer
	}
	return mavenReplace(raw, at, at, text)
}

// mavenCut removes raw[start:end], with its whole lines when nothing else
// shares them.
func mavenCut(raw []byte, start, end int) []byte {
	if lineStart, ok := mavenLineStart(raw, start); ok {
		lineEnd := end
		for lineEnd < len(raw) && (raw[lineEnd] == ' ' || raw[lineEnd] == '\t' || raw[lineEnd] == '\r') {
			lineEnd++
		}
		if lineEnd == len(raw) || raw[lineEnd] == '\n' {
			start, end = lineStart, min(lineEnd+1, len(raw))
		}
	}
	return mavenReplace(raw, start, end, "")
}

// mavenIndent returns the whitespace before at on its line, or "" when other
// text precedes at.
func mavenIndent(raw []byte, at int) string {
	if start, ok := mavenLineStart(raw, at); ok {
		return string(raw[start:at])
	}
	return ""
}

// mavenLineStart returns where at's line starts when only spaces or tabs
// precede at on it.
func mavenLineStart(raw []byte, at int) (int, bool) {
	i := at
	for i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
		i--
	}
	return i, i == 0 || raw[i-1] == '\n'
}

func mavenReplace(raw []byte, start, end int, text string) []byte {
	return slices.Concat(raw[:start], []byte(text), raw[end:])
}

var _ Writer = (*MavenSettingsWriter)(nil)
