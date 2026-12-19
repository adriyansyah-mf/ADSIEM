//go:build !windows

package task

import (
	"os/exec"
	"syscall"
)

// killTreeOnCancel runs cmd in its own process group and, when its context
// ends, kills the whole group: a timed-out exec must not leave the children
// it started (a shell's pipeline, a backgrounded job) running on the host.
func killTreeOnCancel(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
