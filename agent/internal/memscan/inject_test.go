package memscan

import (
	"encoding/binary"
	"strings"
	"testing"
)

func peHeader() []byte {
	b := make([]byte, 0x400)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3C:], 0xF8)
	copy(b[0xF8:], "PE\x00\x00")
	return b
}

func TestInjectedHeaders(t *testing.T) {
	mem := map[uint64][]byte{
		0x10000: peHeader(), // headers r--, code r-x right after: reflective DLL
		0x30000: peHeader(), // a PE copy in plain data memory: not reported
		0x50000: append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 9)...),
		0x70000: peHeader(), // a mapped image: the loader's own
	}
	mem[0x50000] = append(mem[0x50000], 3, 0) // e_type ET_DYN
	regions := []Region{
		{Start: 0x10000, End: 0x11000, Perms: "r--", Kind: "private"},
		{Start: 0x11000, End: 0x15000, Perms: "r-x", Kind: "private"},
		{Start: 0x30000, End: 0x32000, Perms: "rw-", Kind: "private"},
		{Start: 0x50000, End: 0x52000, Perms: "r-x", Kind: "anon"},
		{Start: 0x70000, End: 0x71000, Perms: "r--", Kind: "image"},
		{Start: 0x71000, End: 0x75000, Perms: "r-x", Kind: "image"},
	}
	read := func(a uint64, n int) []byte { return mem[a] }
	got := injectedHeaders(7, "victim.exe", regions, read)
	if len(got) != 2 || got[0].Kind != "injected_pe" || got[1].Kind != "injected_elf" {
		t.Fatalf("findings %+v", got)
	}
	if got[0].Detail != "address=0x10000 size=20480 perms=r--" {
		t.Fatalf("detail %q", got[0].Detail)
	}
}

func TestUnbackedStarts(t *testing.T) {
	regions := []Region{
		{Start: 0x10000, End: 0x20000, Perms: "r-x", Kind: "private"},
		{Start: 0x7ff000000000, End: 0x7ff000100000, Perms: "r-x", Kind: "image"},
		{Start: 0x40000, End: 0x50000, Perms: "rw-", Kind: "private"},
	}
	starts := map[int]uint64{11: 0x7ff000001234, 12: 0x10040, 13: 0x40010, 14: 0}
	got := unbackedStarts(9, "svchost.exe", regions, starts)
	if len(got) != 1 || got[0].TID != 12 || !strings.HasPrefix(got[0].Detail, "start=0x10040 region=0x10000") {
		t.Fatalf("findings %+v", got)
	}
}

func TestSweepReportsInjectionOnce(t *testing.T) {
	var lines []string
	s := &Sweeper{Push: func(lt, l string) {
		if lt == LogTypeEvasion {
			lines = append(lines, l)
		}
	}}
	finding := []TamperEvent{{Kind: "unbacked_thread", PID: 5, TID: 6, Image: "x.exe", Detail: "start=0x1"}}
	s.procs = func() ([]Proc, error) { return []Proc{{PID: 5, Image: "x.exe"}}, nil }
	s.regions = func(int) ([]Region, error) { return nil, nil }
	s.inspect = func(int, string) []TamperEvent { return finding }
	s.Sweep()
	s.Sweep()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "event=unbacked_thread pid=5") {
		t.Fatalf("lines %q", lines)
	}
	finding = nil
	s.Sweep()
	finding = []TamperEvent{{Kind: "unbacked_thread", PID: 5, TID: 6, Image: "x.exe", Detail: "start=0x1"}}
	s.Sweep()
	if len(lines) != 2 {
		t.Fatalf("a finding that came back must be reported again: %q", lines)
	}
}
