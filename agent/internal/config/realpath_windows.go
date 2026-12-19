//go:build windows

package config

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// VOLUME_NAME_DOS (golang.org/x/sys exports only FILE_NAME_* flags).
const volumeNameDOS = 0x0

// realPath returns the final path of an existing file or directory. Since Go
// 1.23 filepath.EvalSymlinks leaves junctions (mount points) alone, so a
// junction inside the state directory could point the evidence journal
// anywhere; the handle's final path follows every reparse point.
func realPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// a directory this user may not open (C:\ProgramData\SIEM read by a
		// non-admin tool): only SYSTEM/Administrators could have planted a
		// junction in it, and the agent itself runs as SYSTEM
		return filepath.EvalSymlinks(path)
	}
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS)
	if err != nil {
		return "", err
	}
	if int(n) > len(buf) {
		buf = make([]uint16, n)
		if n, err = windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS); err != nil {
			return "", err
		}
	}
	s := windows.UTF16ToString(buf[:n])
	switch {
	case strings.HasPrefix(s, `\\?\UNC\`):
		s = `\\` + s[len(`\\?\UNC\`):]
	case strings.HasPrefix(s, `\\?\`):
		s = s[len(`\\?\`):]
	}
	return s, nil
}
