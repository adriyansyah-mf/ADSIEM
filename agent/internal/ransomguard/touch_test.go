package ransomguard

import (
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/linsensor"
)

func wrote(pid, ppid uint32, image, path string, at time.Duration) linsensor.FileEvent {
	return linsensor.FileEvent{Time: t0.Add(at), Action: "write", Path: path, PID: pid, PPID: ppid, Image: image}
}

func sortedDirs(d *detector, pid uint32) (time.Time, []string) {
	since, dirs := d.touchedBy(pid)
	sort.Strings(dirs)
	return since, dirs
}

// A PID reused by the ransomware must not hand rollback the earlier
// process's start time and folders: an old start finds no snapshot (or
// reverts hours of the user's work), and the folders are not the attack's.
func TestTouchedForgetsTheProcessThatHadThePIDBefore(t *testing.T) {
	d := newDetector(nil)
	d.touch(wrote(9, 1, "/usr/bin/editor", "/home/a/notes/todo.txt", 0))
	d.touch(wrote(9, 1, "/tmp/.x/crypt", "/home/a/docs/report.docx", 3*time.Hour))
	since, dirs := sortedDirs(d, 9)
	if !since.Equal(t0.Add(3*time.Hour)) || len(dirs) != 1 || dirs[0] != "/home/a/docs" {
		t.Fatalf("since=%v dirs=%v", since.Sub(t0), dirs)
	}
}

// The same long-running program (an interpreter, explorer.exe) that writes
// now and then and later turns hostile: rollback covers the burst, not the
// whole day of its ordinary writes.
func TestTouchedStartsOverAfterALongQuietSpell(t *testing.T) {
	d := newDetector(nil)
	d.touch(wrote(9, 1, "/usr/bin/python3", "/home/a/proj/out.csv", 0))
	d.touch(wrote(9, 1, "/usr/bin/python3", "/home/a/docs/a.docx", 2*time.Hour))
	d.touch(wrote(9, 1, "/usr/bin/python3", "/home/a/pics/b.jpg", 2*time.Hour+time.Minute))
	since, dirs := sortedDirs(d, 9)
	if !since.Equal(t0.Add(2*time.Hour)) || len(dirs) != 2 || dirs[0] != "/home/a/docs" || dirs[1] != "/home/a/pics" {
		t.Fatalf("since=%v dirs=%v", since.Sub(t0), dirs)
	}
}

// Steady writes with short pauses stay one run.
func TestTouchedKeepsOneRunAcrossShortPauses(t *testing.T) {
	d := newDetector(nil)
	for i := 0; i < 10; i++ {
		d.touch(wrote(9, 1, "/tmp/.x/crypt", "/home/a/d"+string(rune('0'+i))+"/f", time.Duration(i)*5*time.Minute))
	}
	since, dirs := d.touchedBy(9)
	if !since.Equal(t0) || len(dirs) != 10 {
		t.Fatalf("since=%v dirs=%d", since.Sub(t0), len(dirs))
	}
}

// The guard kills the whole tree; what the children it started encrypted
// is rolled back too. Another process's writes are not.
func TestTouchedIncludesTheKilledProcessesChildren(t *testing.T) {
	d := newDetector(nil)
	d.touch(wrote(11, 10, "/tmp/.x/worker", "/home/a/pics/b.jpg", time.Second))
	d.touch(wrote(12, 11, "/tmp/.x/worker", "/srv/share/c.xlsx", 2*time.Second))
	d.touch(wrote(10, 1, "/tmp/.x/crypt", "/home/a/docs/a.docx", 3*time.Second))
	d.touch(wrote(20, 1, "/usr/bin/editor", "/home/a/notes/n.txt", 2*time.Second))
	// an old process whose parent once had PID 10, long before
	d.touch(wrote(30, 10, "/usr/bin/cp", "/home/a/old/o.txt", -5*time.Hour))
	since, dirs := sortedDirs(d, 10)
	want := []string{"/home/a/docs", "/home/a/pics", "/srv/share"}
	if !since.Equal(t0.Add(time.Second)) || len(dirs) != len(want) {
		t.Fatalf("since=%v dirs=%v", since.Sub(t0), dirs)
	}
	for i := range want {
		if dirs[i] != want[i] {
			t.Fatalf("dirs=%v, want %v", dirs, want)
		}
	}
}

// A hijacked long-lived parent (explorer.exe) has the user's applications
// as children: what Word saved is the user's work, not rolled back. A
// child dropped in a user-writable folder is.
func TestTouchedLeavesOutInstalledApplicationsAmongTheChildren(t *testing.T) {
	d := newDetector(nil)
	d.touch(wrote(10, 1, `C:\Windows\explorer.exe`, `C:\Users\a\Desktop\x.docx`, time.Minute))
	d.touch(wrote(11, 10, `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
		`C:\Users\a\Documents\Reports\q4.docx`, 2*time.Minute))
	d.touch(wrote(12, 10, `C:\Users\a\AppData\Local\Temp\w.exe`, `C:\Users\a\Pictures\p.jpg`, 2*time.Minute))
	_, dirs := sortedDirs(d, 10)
	if len(dirs) != 2 || dirs[0] != `C:\Users\a\Desktop` || dirs[1] != `C:\Users\a\Pictures` {
		t.Fatalf("dirs=%v", dirs)
	}
}

// A kill hands rollback the stopped process's run: when it began and the
// folders it and its children wrote in.
func TestGuardKillHandsRollbackWhatTheTreeTouched(t *testing.T) {
	dir := t.TempDir()
	var out sink
	stopped := make(chan Stopped, 1)
	g := New(Options{Push: out.push, CanaryDirs: []string{dir}, Kill: true,
		OnStopped: func(s Stopped) { stopped <- s }})
	g.response = func(uint32) (int, error) { return 2, nil }
	g.can.plant()
	g.Observe(wrote(43, 42, "/tmp/.x/worker", "/srv/share/a.xlsx", time.Second))
	g.Observe(wrote(42, 1, "/tmp/.x/crypt", "/home/a/docs/r.docx", 2*time.Second))
	canary := filepath.Join(dir, ".siem-canary.pdf")
	g.Observe(linsensor.FileEvent{Time: t0.Add(3 * time.Second), Action: "rename", From: canary, Path: canary + ".locked",
		PID: 42, PPID: 1, Image: "/tmp/.x/crypt"})
	out.wait(t, 1)
	select {
	case s := <-stopped:
		if s.PID != 42 || !s.Since.Equal(t0.Add(time.Second)) || len(s.Dirs) != 3 {
			t.Fatalf("stopped = %+v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("rollback was not called after the kill")
	}
}
