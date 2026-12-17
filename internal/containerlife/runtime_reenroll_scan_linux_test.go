//go:build linux

package containerlife

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// reenrollBackend is a test backend for a worker that is re-enrolled on
// purpose. Heartbeats of the device that sent the first start are answered as
// if a second worker held the same identity; every other request is accepted.
// With clone set to false nothing is ever rejected. It records when the start
// of the new identity was accepted.
type reenrollBackend struct {
	rec         recorder
	clone       bool
	original    atomic.Value // device ID of the first start
	mu          sync.Mutex
	acceptedAt  time.Time // when the start of the new identity was answered
	acceptedDev string
}

func (b *reenrollBackend) handle(w http.ResponseWriter, req *http.Request) {
	var e model.ContainerLifecycleEvent
	_ = json.NewDecoder(req.Body).Decode(&e)
	b.rec.add(e)
	if e.Event == "start" && b.original.Load() == nil {
		b.original.Store(e.DeviceID)
	}
	if b.clone && e.Event == "heartbeat" && e.DeviceID == b.original.Load().(string) {
		replyStale(w, competingWriter(e))
		return
	}
	reply(w, true)
	if e.Event == "start" && e.DeviceID != b.original.Load().(string) {
		b.mu.Lock()
		b.acceptedAt, b.acceptedDev = time.Now(), e.DeviceID
		b.mu.Unlock()
	}
}

func (b *reenrollBackend) accepted() (time.Time, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.acceptedAt, b.acceptedDev
}

// scanRecords returns the scan log as lines split on "|".
func scanRecords(path string, fields int) [][]string {
	b, _ := os.ReadFile(path)
	var out [][]string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Split(line, "|"); len(f) == fields {
			out = append(out, f)
		}
	}
	return out
}

// The scan interval is an hour, the heartbeat period 50 ms. After a forced
// re-enrolment the scan under the new device ID must start within a few
// heartbeat periods of the accepted start, as a first scan with the new start
// ID, and the loop must then fall quiet again until the next interval.
func TestReenrollStartsScanWithoutWaitingForInterval(t *testing.T) {
	scanLog := filepath.Join(t.TempDir(), "scans")
	t.Setenv("DMG_TEST_SCAN_LOG", scanLog)
	b := &reenrollBackend{clone: true}
	r := reviewRuntime(t, b.handle)
	r.binary = filepath.Join(r.dir, "scan")
	script := "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$STEPSEC_DEVICE_ID\" \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_SCAN_LOG\"\n"
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	setScanFrequency(t, r, "1")
	w := startWorker(t, r)

	var newDevice string
	var acceptedAt, seenAt time.Time
	waitFor(t, "a scan under the new device", func() bool {
		var at time.Time
		at, newDevice = b.accepted()
		for _, l := range scanRecords(scanLog, 3) {
			if newDevice != "" && l[0] == newDevice {
				acceptedAt, seenAt = at, time.Now()
				return true
			}
		}
		return false
	})
	if lag, limit := seenAt.Sub(acceptedAt), 20*r.heartbeatEvery; lag > limit {
		t.Errorf("scan under the new device started %s after its start was accepted, want within %s", lag, limit)
	}
	// Let the loop run on: a spinning loop would keep adding scans.
	heartbeats := func() (n int) {
		for _, e := range b.rec.snapshot() {
			if e.Event == "heartbeat" && e.DeviceID == newDevice {
				n++
			}
		}
		return n
	}
	after := heartbeats() + 10
	waitFor(t, "heartbeats after the first scan of the new device", func() bool { return heartbeats() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}

	original := b.original.Load().(string)
	var oldStart, newStart string
	for _, e := range b.rec.snapshot() {
		switch {
		case e.Event != "start":
		case e.DeviceID == original:
			oldStart = e.StartID
		case e.DeviceID == newDevice:
			newStart = e.StartID
		}
	}
	scans := scanRecords(scanLog, 3)
	if len(scans) != 2 {
		t.Fatalf("got %d scans, want one per identity: %v", len(scans), scans)
	}
	if want := []string{original, oldStart, "1"}; strings.Join(scans[0], "|") != strings.Join(want, "|") {
		t.Errorf("scan under the old identity = %v, want %v", scans[0], want)
	}
	if newStart == "" || newStart == oldStart {
		t.Fatalf("new start ID %q, old %q", newStart, oldStart)
	}
	if want := []string{newDevice, newStart, "1"}; strings.Join(scans[1], "|") != strings.Join(want, "|") {
		t.Errorf("scan under the new identity = %v, want %v (a first scan)", scans[1], want)
	}
}

// Without a re-enrolment the accepted start of the worker itself must not
// cause a second scan: the next one is a scan interval away.
func TestNoReenrollNoExtraScan(t *testing.T) {
	scanLog := filepath.Join(t.TempDir(), "scans")
	t.Setenv("DMG_TEST_SCAN_LOG", scanLog)
	b := &reenrollBackend{}
	r := reviewRuntime(t, b.handle)
	r.binary = filepath.Join(r.dir, "scan")
	script := "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$STEPSEC_DEVICE_ID\" \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_SCAN_LOG\"\n"
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	setScanFrequency(t, r, "1")
	w := startWorker(t, r)
	waitFor(t, "the first scan", func() bool { return len(scanRecords(scanLog, 3)) >= 1 })
	after := b.rec.ticks() + 20
	waitFor(t, "heartbeats after the first scan", func() bool { return b.rec.ticks() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	if n := b.rec.count("start"); n != 1 {
		t.Fatalf("%d starts, want 1", n)
	}
	scans := scanRecords(scanLog, 3)
	if len(scans) != 1 || scans[0][2] != "1" {
		t.Fatalf("scans = %v, want exactly one first scan", scans)
	}
}

// A scan that is already running when the worker re-enrols is left alone. The
// scan under the new identity starts only once it has ended, so two scan
// children never run at once.
func TestReenrollWaitsForRunningScan(t *testing.T) {
	scanLog := filepath.Join(t.TempDir(), "scans")
	release := filepath.Join(t.TempDir(), "release")
	t.Setenv("DMG_TEST_SCAN_LOG", scanLog)
	t.Setenv("DMG_TEST_RELEASE", release)
	b := &reenrollBackend{clone: true}
	r := reviewRuntime(t, b.handle)
	r.binary = filepath.Join(r.dir, "scan")
	script := "#!/bin/sh\n" +
		"printf 'begin|%s|%s\\n' \"$STEPSEC_DEVICE_ID\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_SCAN_LOG\"\n" +
		"while [ ! -f \"$DMG_TEST_RELEASE\" ]; do sleep 0.02; done\n" +
		"printf 'end|%s|\\n' \"$STEPSEC_DEVICE_ID\" >> \"$DMG_TEST_SCAN_LOG\"\n"
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	setScanFrequency(t, r, "1")
	w := startWorker(t, r)
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0600) })

	waitFor(t, "the new identity's start to be accepted", func() bool {
		_, device := b.accepted()
		return device != ""
	})
	// The old scan is still running: no second child may start beside it.
	after := b.rec.ticks() + 10
	waitFor(t, "heartbeats while the old scan runs", func() bool { return b.rec.ticks() >= after })
	if scans := scanRecords(scanLog, 3); len(scans) != 1 || scans[0][0] != "begin" {
		t.Fatalf("while the old scan runs, scan log = %v", scans)
	}
	if err := os.WriteFile(release, nil, 0600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the scan under the new identity to end", func() bool { return len(scanRecords(scanLog, 3)) >= 4 })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	original := b.original.Load().(string)
	_, newDevice := b.accepted()
	scans := scanRecords(scanLog, 3)
	want := [][]string{
		{"begin", original, "1"},
		{"end", original, ""},
		{"begin", newDevice, "1"},
		{"end", newDevice, ""},
	}
	if len(scans) != len(want) {
		t.Fatalf("scan log = %v, want %v", scans, want)
	}
	for i := range want {
		if strings.Join(scans[i], "|") != strings.Join(want[i], "|") {
			t.Errorf("scan log line %d = %v, want %v", i, scans[i], want[i])
		}
	}
}
