//go:build linux

package persist

import "testing"

func TestLinuxPatternsSeeTheProfile(t *testing.T) {
	w := &FileWatcher{Patterns: Patterns(nil)}
	if _, ok := w.list()["/etc/profile"]; !ok {
		t.Skip("no /etc/profile here")
	}
	w.Baseline()
	if len(w.files) == 0 || w.files["/etc/profile"].content == nil {
		t.Fatal("the baseline kept nothing")
	}
}
