package yarascan

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A real script started by the kernel: /proc/<pid>/exe is its interpreter,
// and both are scanned under their own names.
func TestExecFilesOfARunningScript(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep here")
	}
	sh, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh here")
	}
	script := filepath.Join(t.TempDir(), "ctl")
	os.WriteFile(script, []byte("#!/bin/sh\n"+sleep+" 5\n"), 0o755)
	cmd := exec.Command(script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	time.Sleep(200 * time.Millisecond)

	got := ExecFiles(uint32(cmd.Process.Pid), script)
	if len(got) != 2 || got[0] != (ExecFile{script, script}) || got[1].Path != sh {
		t.Fatalf("script: %+v (interpreter %s)", got, sh)
	}

	// a program: read through the process
	prog := exec.Command(sleep, "5")
	if err := prog.Start(); err != nil {
		t.Fatal(err)
	}
	defer prog.Process.Kill()
	time.Sleep(100 * time.Millisecond)
	if got := ExecFiles(uint32(prog.Process.Pid), sleep); len(got) != 1 || got[0].Path != sleep {
		t.Fatalf("program: %+v", got)
	}
}
