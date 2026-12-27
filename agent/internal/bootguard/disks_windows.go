//go:build windows

package bootguard

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// Physical are \\.\PhysicalDrive0..31 (raw access needs Administrators;
// sector 0 lies outside every volume, so writing it needs no volume lock).
type Physical struct{}

func (Physical) List() ([]string, error) {
	var out []string
	for i := 0; i < 32; i++ {
		name := fmt.Sprintf(`\\.\PhysicalDrive%d`, i)
		p, _ := windows.UTF16PtrFromString(name)
		h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		windows.CloseHandle(h)
		out = append(out, name)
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
	f, err := os.OpenFile(disk, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteAt(b, 0); err != nil {
		return err
	}
	return f.Sync()
}
