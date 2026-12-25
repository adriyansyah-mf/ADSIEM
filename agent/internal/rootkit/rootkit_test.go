package rootkit

import (
	"runtime"
	"strings"
	"testing"
)

type fakeHost struct {
	listing  []map[int]bool // successive listings
	calls    int
	live     map[int]bool
	infos    map[int]Hidden
	maxProbe int
}

func (f *fakeHost) listed() (map[int]bool, error) {
	l := f.listing[min(f.calls, len(f.listing)-1)]
	f.calls++
	return l, nil
}
func (f *fakeHost) maxPID() int         { return f.maxProbe }
func (f *fakeHost) alive(pid int) bool  { return f.live[pid] }
func (f *fakeHost) info(pid int) Hidden { return f.infos[pid] }

func TestFindHiddenProcess(t *testing.T) {
	listed := map[int]bool{1: true, 100: true, 200: true}
	h := &fakeHost{
		listing: []map[int]bool{listed, {1: true, 100: true, 200: true, 300: true}},
		live:    map[int]bool{1: true, 100: true, 101: true, 200: true, 300: true, 666: true},
		infos: map[int]Hidden{
			101: {Comm: "worker", Tgid: 100},                        // a thread of 100
			666: {Comm: "kworker_x", Exe: "/dev/shm/.k", Tgid: 666}, // hidden
		},
		maxProbe: 1000,
	}
	got, err := Find(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].PID != 666 || got[0].Proof != "signal+stat" {
		t.Fatalf("found %+v", got)
	}
	line := got[0].Line()
	want := `event=hidden_process pid=666 image="/dev/shm/.k" function="kworker_x" detail="found by signal+stat, missing from the /proc listing" trigger=sweep`
	if line != want {
		t.Fatalf("line %s", line)
	}
}

func TestFindNothingWhenAllListed(t *testing.T) {
	l := map[int]bool{1: true, 2: true}
	h := &fakeHost{listing: []map[int]bool{l}, live: map[int]bool{1: true, 2: true}, maxProbe: 100}
	if got, _ := Find(h); len(got) != 0 {
		t.Fatalf("found %+v", got)
	}
}

func TestCheckerReportsOncePerProcess(t *testing.T) {
	var lines []string
	h := &fakeHost{listing: []map[int]bool{{1: true}}, live: map[int]bool{1: true, 50: true},
		infos: map[int]Hidden{50: {Tgid: 50}}, maxProbe: 100}
	c := &Checker{Push: func(lt, l string) {
		if lt != LogType {
			t.Fatalf("log type %s", lt)
		}
		lines = append(lines, l)
	}, host: h}
	c.Check()
	c.Check()
	if len(lines) != 1 || !strings.Contains(lines[0], "pid=50") {
		t.Fatalf("lines %q", lines)
	}
}

// On Linux, the real host: nothing is hidden on a clean machine (the test
// itself and its threads are listed or are threads).
func TestRealHostClean(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	got, err := Find(osHost())
	if err != nil {
		t.Skip(err)
	}
	if len(got) != 0 {
		t.Fatalf("hidden processes on a clean host: %+v", got)
	}
}
