//go:build windows

package ransomguard

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32          = windows.NewLazySystemDLL("netapi32.dll")
	procNetFileEnum   = netapi32.NewProc("NetFileEnum")
	procNetSessEnum   = netapi32.NewProc("NetSessionEnum")
	procNetSessDel    = netapi32.NewProc("NetSessionDel")
	procNetBufferFree = netapi32.NewProc("NetApiBufferFree")
)

const (
	nerrSuccess        = 0
	errMoreData        = 234
	maxPreferredLength = 0xFFFFFFFF
)

// fileInfo3 is FILE_INFO_3.
type fileInfo3 struct {
	ID, Permissions, NumLocks uint32
	Path, User                *uint16
}

// sessionInfo10 is SESSION_INFO_10.
type sessionInfo10 struct {
	Client, User   *uint16
	Time, IdleTime uint32
}

type netAPI struct{}

// enum runs a Net*Enum call to the end, handing each buffer to each.
func enum(proc *windows.LazyProc, level uintptr, each func(buf unsafe.Pointer, n uint32)) error {
	var resume uintptr
	for {
		var buf unsafe.Pointer
		var read, total uint32
		// the conversions stay in the call's own argument list: Call is
		// //go:uintptrescapes, which moves these variables to the heap and
		// keeps them alive; a []uintptr built beforehand does neither, and a
		// stack move during the call would leave Windows writing to stale
		// addresses
		r, _, _ := proc.Call(0, 0, 0, level, uintptr(unsafe.Pointer(&buf)), maxPreferredLength,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if buf != nil {
			each(buf, read)
			procNetBufferFree.Call(uintptr(buf))
		}
		switch r {
		case nerrSuccess:
			return nil
		case errMoreData:
			continue
		default:
			return fmt.Errorf("%s: %w", proc.Name, windows.Errno(r))
		}
	}
}

func (netAPI) openFiles() ([]openFile, error) {
	var out []openFile
	err := enum(procNetFileEnum, 3, func(buf unsafe.Pointer, n uint32) {
		for _, f := range unsafe.Slice((*fileInfo3)(buf), n) {
			out = append(out, openFile{Path: windows.UTF16PtrToString(f.Path), User: windows.UTF16PtrToString(f.User)})
		}
	})
	return out, err
}

func (netAPI) sessions() ([]smbSession, error) {
	var out []smbSession
	err := enum(procNetSessEnum, 10, func(buf unsafe.Pointer, n uint32) {
		for _, s := range unsafe.Slice((*sessionInfo10)(buf), n) {
			out = append(out, smbSession{Client: windows.UTF16PtrToString(s.Client), User: windows.UTF16PtrToString(s.User)})
		}
	})
	return out, err
}

func (netAPI) dropSession(client, user string) error {
	c, err := windows.UTF16PtrFromString(client)
	if err != nil {
		return err
	}
	u, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return err
	}
	if r, _, _ := procNetSessDel.Call(0, uintptr(unsafe.Pointer(c)), uintptr(unsafe.Pointer(u))); r != nerrSuccess {
		return fmt.Errorf("NetSessionDel: %w", windows.Errno(r))
	}
	return nil
}

// SMBStopper is Options.StopRemote on Windows: block cuts a client address
// off (the agent's firewall).
func SMBStopper(block func(ip string) error) func(paths []string) (string, error) {
	return func(paths []string) (string, error) { return stopRemote(netAPI{}, block, paths) }
}
