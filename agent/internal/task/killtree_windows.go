//go:build windows

package task

import (
	"os/exec"
	"strconv"
)

// killTreeOnCancel: when cmd's context ends, taskkill /T ends the process
// and every descendant (a timed-out exec must not leave what it started
// running), then the process itself is killed in case taskkill could not.
func killTreeOnCancel(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		return cmd.Process.Kill()
	}
}
