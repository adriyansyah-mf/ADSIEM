//go:build linux

package devcontrol

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
)

// UdevRule marks every USB block device read-only as it appears.
const UdevRule = "/etc/udev/rules.d/90-siem-usb-readonly.rules"

const udevContent = `# Written by the SIEM agent (group policy usb_storage: read_only); removed when it changes.
ACTION=="add|change", SUBSYSTEM=="block", ENV{ID_BUS}=="usb", RUN+="/sbin/blockdev --setro /dev/%k"
`

// LinuxReadOnly writes or removes the udev rule and reloads udev.
func LinuxReadOnly(on bool) error {
	cur, err := os.ReadFile(UdevRule)
	exists := err == nil
	switch {
	case on && exists && bytes.Equal(cur, []byte(udevContent)):
		return nil
	case on:
		if err := os.WriteFile(UdevRule, []byte(udevContent), 0o644); err != nil {
			return err
		}
	case !exists:
		return nil
	default:
		if err := os.Remove(UdevRule); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if p, err := exec.LookPath("udevadm"); err == nil {
		exec.Command(p, "control", "--reload").Run()
	}
	return nil
}

// Present: portable devices and Bluetooth are reported on Windows only.
func Present() []Device { return nil }
