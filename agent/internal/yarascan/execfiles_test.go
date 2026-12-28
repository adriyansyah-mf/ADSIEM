package yarascan

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExecFilesScanEachFileUnderItsOwnName(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "zmprov")
	interp := filepath.Join(dir, "bash")
	os.WriteFile(script, []byte("#!/bin/bash\nexec java ...\n"), 0o755)
	os.WriteFile(interp, []byte("\x7fELF bash"), 0o755)

	for name, c := range map[string]struct {
		image, cwd, exe string
		want            []ExecFile
	}{
		// a program: its bytes are read through /proc/<pid>/exe, which also
		// works when it deleted itself
		"program": {script, "", script, []ExecFile{{script, "/proc/9/exe"}}},
		"deleted": {script, "", script + " (deleted)", []ExecFile{{script, "/proc/9/exe"}}},
		// a script: /proc/<pid>/exe is its interpreter. Reading that under
		// the script's name reported Zimbra's control scripts with bash's
		// bytes (2026-12-28).
		"script": {script, "", interp, []ExecFile{{script, script}, {interp, "/proc/9/exe"}}},
		// a relative name is the process's working directory's
		"relative": {"./run.sh", "/home/u", interp, []ExecFile{{"/home/u/run.sh", "/home/u/run.sh"}, {interp, "/proc/9/exe"}}},
		// the process is gone: the image is all there is
		"gone": {script, "", "", []ExecFile{{script, script}}},
	} {
		got := execFiles(c.image, c.cwd, "/proc/9/exe", c.exe, func(a, b string) bool {
			// /proc/9/exe stands for c.exe in this test
			if b == "/proc/9/exe" {
				b = c.exe
			}
			sa, ea := os.Stat(a)
			sb, eb := os.Stat(b)
			return ea == nil && eb == nil && os.SameFile(sa, sb)
		})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}
