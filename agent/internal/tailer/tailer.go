package tailer

import (
	"bufio"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siem-platform/agent/internal/buffer"
)

// Tail reads new lines from path and pushes them to buf.
// path may contain glob wildcards (*,?,[]) — in that case the newest
// matching file is tailed and the tailer switches to newer files as
// they appear (daily rotation).
// Stops when stopCh is closed.
func Tail(path, logType string, buf *buffer.Buffer, stopCh <-chan struct{}) {
	if isGlob(path) {
		tailGlob(path, logType, buf, stopCh)
	} else {
		tailFixed(path, logType, buf, stopCh)
	}
}

func isGlob(path string) bool {
	return strings.ContainsAny(path, "*?[")
}

// resolveNewest returns the path of the most-recently-modified file
// matching the glob pattern, or "" if none match.
func resolveNewest(pattern string) string {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return ""
	}
	newest := ""
	var newestMod time.Time
	for _, m := range matches {
		fi, err := os.Stat(m)
		if err != nil {
			continue
		}
		if fi.ModTime().After(newestMod) {
			newestMod = fi.ModTime()
			newest = m
		}
	}
	return newest
}

const (
	pollEvery = 200 * time.Millisecond
	// partialFlushAfter: a line still without its newline after this long is
	// sent as it is (a last line the writer never ends). Before it, the rest
	// of the line is waited for: a writer flushing mid-line (4 KiB stdio
	// buffers, a busy access log) otherwise had one event sent in two halves.
	partialFlushAfter = 2 * time.Second
	maxPartialLine    = 1 << 20 // a "line" this long without a newline is sent in pieces
	keepCursors       = 16      // files a glob tailer remembers its place in
)

// cursor is where reading of one file stopped, so opening it again
// continues there instead of replaying it or skipping what was written.
type cursor struct {
	fi  os.FileInfo
	pos int64
}

// openAt opens path and positions it: the same file as prev (same inode)
// where reading stopped; at its end when first (the agent just started: no
// replay of the file's history); otherwise from the start (a file rotated in
// or created since: everything in it is new).
func openAt(path string, prev *cursor, first bool) (*os.File, os.FileInfo, error) {
	f, err := openLog(path) // Windows: with FILE_SHARE_DELETE, or the writer could not rotate its log
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	var off int64
	whence := io.SeekStart
	switch {
	case prev != nil && prev.fi != nil && os.SameFile(prev.fi, fi):
		if off = prev.pos; off > fi.Size() {
			off = 0 // truncated while closed
		}
	case first:
		whence = io.SeekEnd
	}
	if _, err := f.Seek(off, whence); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// follow reads f line by line into emit until stop closes (stopped: true)
// or the file should be reopened: reopen reports rotation or a newer file,
// checked at EOF; a read error also ends it. It returns where it stopped.
func follow(f *os.File, fi os.FileInfo, path string, emit func(string), stopCh <-chan struct{}, reopen func() bool) (cursor, bool) {
	pos, _ := f.Seek(0, io.SeekCurrent)
	reader := bufio.NewReaderSize(f, 65536)
	var partial []byte
	var partialAt time.Time
	send := func(b []byte) {
		if line := strings.TrimRight(string(b), "\r\n"); line != "" {
			emit(line)
		}
	}
	flush := func() {
		if len(partial) > 0 {
			send(partial)
			partial = partial[:0]
		}
	}
	for {
		select {
		case <-stopCh:
			flush()
			return cursor{fi, pos}, true
		default:
		}
		chunk, err := reader.ReadBytes('\n')
		pos += int64(len(chunk))
		if err == nil {
			if len(partial) > 0 {
				send(append(partial, chunk...))
				partial = partial[:0]
			} else {
				send(chunk)
			}
			continue
		}
		if len(chunk) > 0 {
			if len(partial) == 0 {
				partialAt = time.Now()
			}
			if partial = append(partial, chunk...); len(partial) >= maxPartialLine {
				flush()
			}
		}
		if err != io.EOF {
			slog.Error("reader error", "path", path, "err", err)
			flush()
			return cursor{fi, pos}, false
		}
		if len(partial) > 0 && time.Since(partialAt) >= partialFlushAfter {
			flush()
		}
		if reopen() {
			flush()
			return cursor{fi, pos}, false
		}
		// copytruncate rotation (logrotate copytruncate, aaPanel/cloud WAF):
		// same inode, emptied, so the position sits past the new end
		if st, err := f.Stat(); err == nil && st.Size() < pos {
			flush()
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				slog.Info("log file truncated, reading from the start", "path", path, "was", pos, "now", st.Size())
				reader.Reset(f)
				pos = 0
			}
		}
		time.Sleep(pollEvery)
	}
}

// replaced: path now names another file than fi (renamed away and
// recreated). A path missing for a moment is not a replacement yet.
func replaced(path string, fi os.FileInfo) bool {
	st, err := os.Stat(path)
	return err == nil && !os.SameFile(fi, st)
}

// tailGlob tails the newest file matching pattern. When a newer file
// appears (e.g. daily rotation at midnight), it reads that one from the
// beginning; a file it read before is resumed where it stopped.
func tailGlob(pattern, logType string, buf *buffer.Buffer, stopCh <-chan struct{}) {
	cursors := map[string]cursor{}
	first := true
	var missCount int

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		currentPath := resolveNewest(pattern)
		if currentPath == "" {
			if missCount == 0 {
				slog.Warn("no files match glob pattern, will retry", "pattern", pattern)
			}
			missCount = (missCount + 1) % 12
			first = false // a file that shows up later is new: read it whole
			time.Sleep(5 * time.Second)
			continue
		}
		missCount = 0

		var prev *cursor
		if c, ok := cursors[currentPath]; ok {
			prev = &c
		}
		f, fi, err := openAt(currentPath, prev, first)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		first = false
		slog.Info("tailing", "path", currentPath, "type", logType)

		emit := func(line string) { buf.Push(encode(logType, currentPath, line)) }
		reopen := func() bool {
			if newer := resolveNewest(pattern); newer != "" && newer != currentPath {
				slog.Info("newer log file detected, switching", "from", currentPath, "to", newer, "type", logType)
				return true
			}
			if replaced(currentPath, fi) {
				slog.Info("log rotation detected, reopening", "path", currentPath)
				return true
			}
			return false
		}
		cur, stopped := follow(f, fi, currentPath, emit, stopCh, reopen)
		f.Close()
		if stopped {
			return
		}
		if len(cursors) >= keepCursors {
			clear(cursors)
		}
		cursors[currentPath] = cur
	}
}

// tailFixed tails a fixed (non-glob) path, handling log rotation via inode check.
func tailFixed(path, logType string, buf *buffer.Buffer, stopCh <-chan struct{}) {
	var prev *cursor
	first := true
	var missCount int
	emit := func(line string) { buf.Push(encode(logType, path, line)) }
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		f, fi, err := openAt(path, prev, first)
		if err != nil {
			if missCount == 0 {
				slog.Warn("cannot open log file, will retry silently", "path", path, "err", err)
			}
			missCount++
			if missCount >= 60 {
				missCount = 0
			}
			first = false // created later: everything in it is new
			time.Sleep(5 * time.Second)
			continue
		}
		missCount = 0
		first = false
		slog.Info("tailing", "path", path, "type", logType)

		reopen := func() bool {
			if replaced(path, fi) {
				slog.Info("log rotation detected, reopening", "path", path)
				return true
			}
			return false
		}
		cur, stopped := follow(f, fi, path, emit, stopCh, reopen)
		f.Close()
		if stopped {
			return
		}
		prev = &cur
	}
}

// Buffer entries are "logType\x00location\x00line"; location is the file the
// line came from (shown as the event's location, like Wazuh).
func encode(logType, location, rawMessage string) string {
	return logType + "\x00" + location + "\x00" + rawMessage
}

// Encode packs a log type and raw message into one buffer entry for producers
// outside the tailer (procexec, firewall, netwatch, detect) — the same codec,
// with no source file.
func Encode(logType, rawMessage string) string {
	return encode(logType, "", rawMessage)
}

// Decode also accepts the older two-field "logType\x00line" form.
func Decode(entry string) (logType, location, rawMessage string) {
	parts := strings.SplitN(entry, "\x00", 3)
	switch len(parts) {
	case 3:
		return parts[0], parts[1], parts[2]
	case 2:
		return parts[0], "", parts[1]
	}
	return "unknown", "", entry
}
