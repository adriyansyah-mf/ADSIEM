package tailer

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/buffer"
)

// copytruncate rotation keeps the inode and empties the file; the tailer must
// keep reading the lines written after it.
func TestTailSurvivesCopyTruncate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site.log")
	appendLine := func(s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s + "\n")
		f.Close()
	}
	appendLine("old line that is long enough to make the file bigger than what follows")

	buf := buffer.New(100)
	stop := make(chan struct{})
	defer close(stop)
	go Tail(path, "nginx_access_combined", buf, stop)

	got := func(want string) {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if entry, ok := buf.Pop(); ok {
				if _, _, line := Decode(entry); line == want {
					return
				}
				continue
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("line %q never tailed", want)
	}

	time.Sleep(300 * time.Millisecond) // tailer opened the file and sought to EOF
	appendLine("before rotation")
	got("before rotation")

	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	appendLine("after rotation")
	got("after rotation")
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

// lines pops what the tailer produced within d.
func lines(buf *buffer.Buffer, d time.Duration) []string {
	var out []string
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if entry, ok := buf.Pop(); ok {
			_, _, l := Decode(entry)
			out = append(out, l)
			continue
		}
		time.Sleep(20 * time.Millisecond)
	}
	return out
}

// A writer that flushes in the middle of a line (stdio buffers) must not
// get one event sent as two.
func TestTailWaitsForTheRestOfALine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	appendTo(t, path, "")
	buf := buffer.New(100)
	stop := make(chan struct{})
	defer close(stop)
	go Tail(path, "syslog", buf, stop)
	time.Sleep(300 * time.Millisecond)

	appendTo(t, path, `GET /index.php?id=1 HTTP/1.1" 200 `)
	time.Sleep(500 * time.Millisecond) // the tailer reads the half line and hits EOF
	appendTo(t, path, "5120 \"curl/8\"\n")
	got := lines(buf, time.Second)
	if len(got) != 1 || got[0] != `GET /index.php?id=1 HTTP/1.1" 200 5120 "curl/8"` {
		t.Fatalf("got %q", got)
	}

	// a last line the writer never ends is still sent, after a while
	appendTo(t, path, "no newline yet")
	if got := lines(buf, partialFlushAfter+time.Second); len(got) != 1 || got[0] != "no newline yet" {
		t.Fatalf("unterminated line: %q", got)
	}
}

// Rotation by rename: what is written to the new file before the tailer
// notices it must be read too (it was skipped: the new file was opened at
// its end).
func TestTailReadsARotatedInFileFromItsStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	appendTo(t, path, "history\n")
	buf := buffer.New(100)
	stop := make(chan struct{})
	defer close(stop)
	go Tail(path, "linux_auth", buf, stop)
	time.Sleep(300 * time.Millisecond)
	appendTo(t, path, "last of old\n")

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, path, "first of new\nsecond of new\n")
	got := lines(buf, 2*time.Second)
	want := []string{"last of old", "first of new", "second of new"}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// A new daily file of a glob is read from its start; history in the file
// tailed at startup is not replayed.
func TestTailGlobReadsANewDailyFileWhole(t *testing.T) {
	dir := t.TempDir()
	day1 := filepath.Join(dir, "access-2026-12-19.log")
	appendTo(t, day1, "yesterday history\n")
	old := time.Now().Add(-time.Hour)
	os.Chtimes(day1, old, old)
	buf := buffer.New(100)
	stop := make(chan struct{})
	defer close(stop)
	go Tail(filepath.Join(dir, "access-*.log"), "nginx_access_combined", buf, stop)
	time.Sleep(300 * time.Millisecond)

	day2 := filepath.Join(dir, "access-2026-12-20.log")
	appendTo(t, day2, "midnight one\nmidnight two\n")
	got := lines(buf, 2*time.Second)
	if len(got) != 2 || got[0] != "midnight one" || got[1] != "midnight two" {
		t.Fatalf("got %q", got)
	}
}
