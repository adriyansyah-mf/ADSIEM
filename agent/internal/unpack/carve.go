package unpack

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Disk images whose file system is not parsed: VHD and VHDX (Windows mounts
// them on a double-click, so they carry payloads past the Mark of the Web
// like ISO files do), ISO images with only a UDF file system, and raw disk
// images (.img: an MBR, FAT, exFAT or NTFS boot sector). Their files are
// carved instead: file systems keep small files in whole, sector-aligned
// runs, so programs (a PE header and its section table give the size),
// shortcuts and scripts are found at sector boundaries without reading
// NTFS or UDF. A compressed or fragmented file is missed.

const carveAlign = 512

// diskKind names a disk image, or "".
func diskKind(data []byte) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte("vhdxfile")):
		return "vhdx"
	case len(data) >= 512 && (bytes.Equal(data[:8], []byte("conectix")) ||
		bytes.Equal(data[len(data)-512:len(data)-504], []byte("conectix"))):
		return "vhd"
	case len(data) >= 0x9006 && !bytes.Equal(data[0x8001:0x8006], []byte("CD001")) &&
		(bytes.Equal(data[0x8001:0x8006], []byte("BEA01")) || bytes.Equal(data[0x8801:0x8806], []byte("NSR02")) ||
			bytes.Equal(data[0x8801:0x8806], []byte("NSR03")) || bytes.Equal(data[0x9001:0x9006], []byte("NSR02")) ||
			bytes.Equal(data[0x9001:0x9006], []byte("NSR03"))):
		return "udf"
	case rawDisk(data):
		return "img"
	}
	return ""
}

// rawDisk: a boot sector (FAT, exFAT, NTFS) or an MBR with a partition.
func rawDisk(b []byte) bool {
	if len(b) < 64<<10 || b[510] != 0x55 || b[511] != 0xAA || (b[0] == 'M' && b[1] == 'Z') {
		return false
	}
	switch {
	case bytes.Equal(b[3:11], []byte("NTFS    ")), bytes.Equal(b[3:11], []byte("EXFAT   ")),
		bytes.Equal(b[0x36:0x3B], []byte("FAT12")), bytes.Equal(b[0x36:0x3B], []byte("FAT16")),
		bytes.Equal(b[0x52:0x57], []byte("FAT32")):
		return true
	}
	for i := 0; i < 4; i++ { // MBR partition entries
		e := b[446+16*i : 446+16*(i+1)]
		if (e[0] == 0 || e[0] == 0x80) && e[4] != 0 && binary.LittleEndian.Uint32(e[12:]) != 0 {
			return true
		}
	}
	return false
}

// peSize is the length of the PE file starting at b[0]: the end of its last
// section or of its certificate table, whichever is later. 0: not a PE.
func peSize(b []byte) int {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return 0
	}
	lfanew := int(binary.LittleEndian.Uint32(b[0x3C:]))
	if lfanew < 0x40 || lfanew > 0x1000 || lfanew+24 > len(b) || !bytes.Equal(b[lfanew:lfanew+4], []byte("PE\x00\x00")) {
		return 0
	}
	coff := lfanew + 4
	nsec := int(binary.LittleEndian.Uint16(b[coff+2:]))
	optSize := int(binary.LittleEndian.Uint16(b[coff+16:]))
	opt := coff + 20
	if nsec == 0 || nsec > 96 || opt+optSize+40*nsec > len(b) {
		return 0
	}
	end := opt + optSize + 40*nsec
	for i := 0; i < nsec; i++ {
		sh := opt + optSize + 40*i
		raw, ptr := int(binary.LittleEndian.Uint32(b[sh+16:])), int(binary.LittleEndian.Uint32(b[sh+20:]))
		if ptr > 0 && raw > 0 && ptr+raw > end {
			end = ptr + raw
		}
	}
	// the certificate table (data directory 4) is a file offset, after the sections
	var dd int
	switch binary.LittleEndian.Uint16(b[opt:]) {
	case 0x10b:
		dd = opt + 96
	case 0x20b:
		dd = opt + 112
	}
	if dd > 0 && dd+5*8 <= opt+optSize {
		off, size := int(binary.LittleEndian.Uint32(b[dd+32:])), int(binary.LittleEndian.Uint32(b[dd+36:]))
		if off > 0 && size > 0 && off+size > end {
			end = off + size
		}
	}
	return end
}

// scriptMarks: text that starts a script worth carving (lower case).
var scriptMarks = [][]byte{
	[]byte("powershell"), []byte("wscript."), []byte("createobject("), []byte("cmd /c"), []byte("cmd.exe"),
	[]byte("<script"), []byte("invoke-"), []byte("iex("), []byte("iex ("), []byte("frombase64string"), []byte("mshta"),
	[]byte("rundll32"), []byte("regsvr32"), []byte("@echo off"), []byte("activexobject"), []byte("#!/"),
}

// textRun is the printable text starting at b[0] (up to the first NUL, at
// most max bytes), or nil when it is short or names nothing a script runs.
func textRun(b []byte, max int) []byte {
	n := 0
	for n < len(b) && n < max {
		c := b[n]
		if c == 0 {
			break
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			return nil // binary
		}
		n++
	}
	if n < 32 {
		return nil
	}
	low := bytes.ToLower(b[:min(n, 4096)])
	for _, m := range scriptMarks {
		if bytes.Contains(low, m) {
			return b[:n]
		}
	}
	return nil
}

// carve finds programs, shortcuts and scripts at sector boundaries.
func (s *state) carve(prefix, kind string, data []byte, depth int) {
	found := 0
	for off := carveAlign; off+0x40 < len(data); {
		b := data[off:]
		switch {
		case b[0] == 'M' && b[1] == 'Z':
			if n := peSize(b); n > 0 {
				if int64(n) > s.lim.EntrySize || n > len(b) {
					s.note("%s: program at 0x%x larger than %d bytes or cut off", kind, off, s.lim.EntrySize)
					n = min(n, len(b))
				} else if !s.add(prefix, fmt.Sprintf("carved-0x%x.exe", off), kind, b[:n], depth) {
					return
				}
				found++
				off += (n + carveAlign - 1) / carveAlign * carveAlign
				continue
			}
		case isLNK(b):
			n := min(len(b), 64<<10)
			if !s.add(prefix, fmt.Sprintf("carved-0x%x.lnk", off), kind, b[:n], depth) {
				return
			}
			found++
		default:
			if t := textRun(b, 1<<20); t != nil {
				if !s.add(prefix, fmt.Sprintf("carved-0x%x.txt", off), kind, t, depth) {
					return
				}
				found++
				off += (len(t) + carveAlign - 1) / carveAlign * carveAlign
				continue
			}
		}
		off += carveAlign
	}
	if found == 0 {
		s.note("%s: nothing carved", kind)
	}
}
