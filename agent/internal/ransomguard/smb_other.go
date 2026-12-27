//go:build !windows

package ransomguard

// SMBStopper: remote encryption over SMB is answered on Windows only (a
// Linux Samba server's writes come from smbd, which the guard kills like
// any other process).
func SMBStopper(func(ip string) error) func(paths []string) (string, error) { return nil }
