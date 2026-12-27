//go:build linux

package bootguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Physical are the whole disks under /sys/block (sd*, nvme*n*, vd*, xvd*,
// hd*, mmcblk*), read from /dev; loop, RAM, device-mapper and optical
// devices are left out.
type Physical struct{}

func (Physical) List() ([]string, error) {
	ents, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		switch {
		case strings.HasPrefix(n, "loop"), strings.HasPrefix(n, "ram"), strings.HasPrefix(n, "dm-"),
			strings.HasPrefix(n, "zram"), strings.HasPrefix(n, "sr"), strings.HasPrefix(n, "md"), strings.HasPrefix(n, "nbd"):
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/block", n, "device")); err != nil {
			continue // virtual
		}
		out = append(out, "/dev/"+n)
	}
	return out, nil
}

func (Physical) Read(disk string, n int) ([]byte, error) {
	f, err := os.Open(disk)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	if _, err := f.ReadAt(b, 0); err != nil {
		return nil, err
	}
	return b, nil
}

func (Physical) Write(disk string, b []byte) error {
	if len(b)%4096 != 0 {
		return errors.New("bootguard: writes must be whole 4 KiB")
	}
	f, err := os.OpenFile(disk, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteAt(b, 0); err != nil {
		return err
	}
	return f.Sync()
}
