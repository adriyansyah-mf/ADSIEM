//go:build windows

package atomicfile

// Windows has only the read-only bit; access comes from the inherited ACL.
func chmodUnsupported() bool { return true }

// MoveFileEx(REPLACE_EXISTING) is durable enough on NTFS; directories cannot
// be fsynced through os.File on Windows.
func syncDir(string) {}
