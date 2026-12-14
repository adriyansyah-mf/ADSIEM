package persist

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Pattern is a set of files a mechanism lives in: Glob (filepath.Glob), or
// every file below Dir.
type Pattern struct {
	Mechanism string
	Glob      string
	Dir       string
	// Assess judges a new (prev nil) or changed file; nil: line by line
	// with AssessLine, only the lines that were not there before.
	Assess func(path string, prev, cur []byte) (Item, bool)
	// Revert takes a suspicious file out; nil: a new file is moved to the
	// vault, a changed one gets its previous content back.
	Revert func(path string, it Item, prev []byte) (string, error)
}

// maxContent: files kept in memory to diff and to put back (profiles,
// crontabs and units are a few KB).
const maxContent = 256 << 10

type fileState struct {
	mod     time.Time
	size    int64
	content []byte // nil when larger than maxContent
}

// FileWatcher polls the persistence files; Baseline first, then Poll.
type FileWatcher struct {
	Patterns []Pattern
	Guard    *Guard
	Vault    *Vault
	// After runs once a file was reverted (systemd: daemon-reload, stop the unit).
	After func(mechanism, path string, moved bool)

	files map[string]fileState
}

func (w *FileWatcher) list() map[string]*Pattern {
	out := map[string]*Pattern{}
	for i := range w.Patterns {
		p := &w.Patterns[i]
		if p.Dir != "" {
			filepath.WalkDir(p.Dir, func(path string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() {
					if _, ok := out[path]; !ok {
						out[path] = p
					}
				}
				return nil
			})
			continue
		}
		matches, _ := filepath.Glob(p.Glob)
		for _, m := range matches {
			if _, ok := out[m]; !ok {
				out[m] = p
			}
		}
	}
	return out
}

func stat(path string) (fileState, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return fileState{}, false
	}
	return fileState{mod: st.ModTime(), size: st.Size()}, true
}

func (s *fileState) load(path string) {
	if s.size > maxContent {
		return
	}
	if b, err := readCapped(path, maxContent); err == nil {
		s.content = b
	}
}

// Baseline records what is there now: never judged.
func (w *FileWatcher) Baseline() {
	w.files = map[string]fileState{}
	for path := range w.list() {
		if s, ok := stat(path); ok {
			s.load(path)
			w.files[path] = s
		}
	}
}

// Poll judges the files that appeared or changed since the last look.
func (w *FileWatcher) Poll() {
	if w.files == nil {
		w.Baseline()
		return
	}
	cur := w.list()
	paths := make([]string, 0, len(cur))
	for p := range cur {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	seen := map[string]bool{}
	for _, path := range paths {
		seen[path] = true
		s, ok := stat(path)
		if !ok {
			continue
		}
		old, known := w.files[path]
		if known && old.mod.Equal(s.mod) && old.size == s.size {
			continue
		}
		s.load(path)
		if known && old.content != nil && bytes.Equal(old.content, s.content) {
			w.files[path] = s
			continue
		}
		var prev []byte
		if known {
			prev = old.content
			if prev == nil {
				prev = []byte{} // changed, but too large to have been kept
			}
		}
		w.files[path] = s
		w.judge(cur[path], path, prev, s, known)
	}
	for path := range w.files {
		if !seen[path] {
			delete(w.files, path)
		}
	}
}

func (w *FileWatcher) judge(p *Pattern, path string, prev []byte, s fileState, known bool) {
	if w.Guard.Off() {
		return
	}
	if s.content == nil && p.Assess == nil {
		return // too large to read: not a crontab or a unit
	}
	var it Item
	var bad bool
	if p.Assess != nil {
		it, bad = p.Assess(path, prev, s.content)
	} else {
		it, bad = assessLines(p.Mechanism, path, prev, s.content)
	}
	if !bad {
		return
	}
	if it.Mechanism == "" {
		it.Mechanism = p.Mechanism
	}
	if it.Location == "" {
		it.Location = path
	}
	revert := func() (string, error) {
		if p.Revert != nil {
			return p.Revert(path, it, prev)
		}
		if w.Vault == nil {
			return "", errors.New("no vault")
		}
		if !known {
			return w.Vault.MoveFile(it.Mechanism, path, it.Command)
		}
		if len(prev) == 0 && s.size > maxContent {
			return "", errTooLarge
		}
		return w.Vault.RestoreFile(it.Mechanism, path, it.Command, prev)
	}
	if !w.Guard.Handle(it, revert) {
		return
	}
	// what the revert left is the new baseline
	if ns, ok := stat(path); ok {
		ns.load(path)
		w.files[path] = ns
	} else {
		delete(w.files, path)
	}
	if w.After != nil {
		w.After(it.Mechanism, path, !known)
	}
}

var errTooLarge = errors.New("the file was too large to keep its previous content")

// assessLines judges the lines of cur that were not in prev.
func assessLines(mechanism, path string, prev, cur []byte) (Item, bool) {
	old := map[string]bool{}
	for _, l := range strings.Split(string(prev), "\n") {
		old[strings.TrimSpace(l)] = true
	}
	var it Item
	var r reasons
	for _, l := range strings.Split(string(cur), "\n") {
		t := strings.TrimSpace(l)
		if old[t] {
			continue
		}
		got := AssessLine(mechanism, t)
		if len(got) == 0 {
			continue
		}
		if it.Command == "" {
			it.Command = t
		}
		for _, x := range got {
			r.add(x)
		}
	}
	it.Reasons = r
	return it, len(r) > 0
}

// Run polls every interval until ctx ends.
func (w *FileWatcher) Run(ctx context.Context, every time.Duration) {
	w.Baseline()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Poll()
		}
	}
}
