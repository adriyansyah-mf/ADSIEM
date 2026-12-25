package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// Injected code that the writable+executable check misses: loaders now
// write a payload into read-write memory and then make it read-execute, so
// no region is ever both. Two traces stay:
//
//   - a program image in private memory (injected_pe / injected_elf): a
//     reflectively loaded DLL or a manually mapped ELF keeps its headers at
//     the start of the allocation, in a region that is executable or right
//     before one. The loader maps real libraries from their files (image or
//     file-backed regions), never into private memory.
//   - a thread that started in private executable memory (unbacked_thread,
//     Windows): shellcode run with CreateRemoteThread, a hollowed or
//     injected payload's main thread. Threads of real programs start inside
//     a mapped image, managed and JIT runtimes' included.

// privateKind: memory no file backs.
func privateKind(k string) bool { return k == "private" || k == "anon" || k == "heap" }

// injectedHeaders returns the private regions that start with a PE or ELF
// header and are executable or directly followed by a private executable
// region (headers read-only, code read-execute). read returns up to n bytes
// at addr.
func injectedHeaders(pid int, image string, regions []Region, read func(addr uint64, n int) []byte) []TamperEvent {
	rs := append([]Region(nil), regions...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].Start < rs[j].Start })
	var out []TamperEvent
	for i, r := range rs {
		// a library deleted on disk after it was loaded (a package upgrade)
		// keeps its path: only nameless memory and memfd files count
		if !privateKind(r.Kind) || !r.Readable() || (r.Path != "" && !strings.HasPrefix(r.Path, "/memfd:")) {
			continue
		}
		next := i+1 < len(rs) && rs[i+1].Start == r.End && privateKind(rs[i+1].Kind) && rs[i+1].Executable()
		if !r.Executable() && !next {
			continue
		}
		head := read(r.Start, 0x400)
		kind := ""
		switch {
		case isPEHeader(head):
			kind = "injected_pe"
		case len(head) >= 18 && bytes.Equal(head[:4], []byte("\x7fELF")) && head[16] >= 2 && head[16] <= 3:
			kind = "injected_elf" // ET_EXEC or ET_DYN
		}
		if kind == "" {
			continue
		}
		size := r.Size()
		if next {
			size += rs[i+1].Size()
		}
		out = append(out, TamperEvent{Kind: kind, PID: pid, Image: image, Function: hexAddr(r.Start),
			Detail: fmt.Sprintf("address=%s size=%d perms=%s", hexAddr(r.Start), size, r.Perms), Trigger: "sweep"})
	}
	return out
}

// isPEHeader: an MZ header whose e_lfanew points at a PE signature.
func isPEHeader(b []byte) bool {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := int(binary.LittleEndian.Uint32(b[0x3C:]))
	return off >= 0x40 && off+4 <= len(b) && bytes.Equal(b[off:off+4], []byte("PE\x00\x00"))
}

// inRegion returns the region holding addr.
func inRegion(regions []Region, addr uint64) (Region, bool) {
	for _, r := range regions {
		if addr >= r.Start && addr < r.End {
			return r, true
		}
	}
	return Region{}, false
}

// unbackedStarts reports threads whose start address is in private
// executable memory. starts maps thread ids to start addresses.
func unbackedStarts(pid int, image string, regions []Region, starts map[int]uint64) []TamperEvent {
	var out []TamperEvent
	for tid, a := range starts {
		if a == 0 {
			continue
		}
		r, ok := inRegion(regions, a)
		if !ok || !privateKind(r.Kind) || !r.Executable() {
			continue
		}
		out = append(out, TamperEvent{Kind: "unbacked_thread", PID: pid, TID: tid, Image: image, Function: hexAddr(r.Start),
			Detail:  fmt.Sprintf("start=%s region=%s size=%d perms=%s", hexAddr(a), hexAddr(r.Start), r.Size(), r.Perms),
			Trigger: "sweep"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TID < out[j].TID })
	return out
}
