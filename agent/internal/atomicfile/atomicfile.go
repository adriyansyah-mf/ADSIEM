// Package atomicfile writes a file so that a reader (or the agent after a
// crash or power loss) sees either the old content or the new one, never a
// truncated mix: the data goes to a temp file in the same directory, is
// synced, and is renamed over the target. A state file cut in half would
// otherwise read as "no state" (quarantine records lost, uninstall locked)
// or stop the agent from starting at all (config.yaml).
package atomicfile

import (
	"os"
	"path/filepath"
)

// Write replaces path with data, created with perm. The temp file lives next
// to path, so it inherits the directory's ACL (Windows) and the rename stays
// on one filesystem.
func Write(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil && !chmodUnsupported() {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		ok = true // already closed and removed
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}
