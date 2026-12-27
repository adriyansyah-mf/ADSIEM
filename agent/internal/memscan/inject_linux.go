//go:build linux

package memscan

// InspectProcess looks for program images (ELF, or PE under Wine) mapped
// into anonymous memory of pid: a manually mapped payload that never touched
// the disk. Thread start addresses are not available on Linux.
func InspectProcess(pid int, image string) []TamperEvent {
	regions, err := Regions(pid)
	if err != nil {
		return nil
	}
	m, err := Open(pid)
	if err != nil {
		return nil
	}
	defer m.Close()
	read := func(addr uint64, n int) []byte {
		b := make([]byte, n)
		k, _ := m.ReadAt(b, addr)
		return b[:k]
	}
	return injectedHeaders(pid, image, regions, read)
}
