//go:build linux

package rootkit

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type procHost struct{}

func osHost() host { return procHost{} }

func (procHost) listed() (map[int]bool, error) {
	f, err := os.Open("/proc")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(names))
	for _, n := range names {
		if pid, err := strconv.Atoi(n); err == nil {
			out[pid] = true
		}
	}
	return out, nil
}

// maxPID: the last pid the kernel handed out (ns_last_pid) plus a margin,
// or the highest listed one; never beyond pid_max. Probing all of pid_max
// (up to 4 million) every sweep is what makes unhide slow.
func (h procHost) maxPID() int {
	limit := readInt("/proc/sys/kernel/pid_max", 32768)
	last := readInt("/proc/sys/kernel/ns_last_pid", 0)
	if listed, err := h.listed(); err == nil {
		for pid := range listed {
			if pid > last {
				last = pid
			}
		}
	}
	return min(last+4096, limit)
}

func readInt(path string, def int) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func (procHost) alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func (procHost) info(pid int) Hidden {
	var h Hidden
	p := "/proc/" + strconv.Itoa(pid)
	if b, err := os.ReadFile(p + "/comm"); err == nil {
		h.Comm = strings.TrimSpace(string(b))
	}
	if exe, err := os.Readlink(p + "/exe"); err == nil {
		h.Exe = exe
	}
	if f, err := os.Open(p + "/status"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "Tgid:"); ok {
				h.Tgid, _ = strconv.Atoi(strings.TrimSpace(v))
				break
			}
		}
		f.Close()
	}
	return h
}
