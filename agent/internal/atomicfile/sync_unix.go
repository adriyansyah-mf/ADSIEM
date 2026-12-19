//go:build !windows

package atomicfile

import "os"

func chmodUnsupported() bool { return false }

// syncDir makes the rename itself durable (the directory entry).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
