package unpack

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"strings"
)

// Compiled HTML Help (.chm, "ITSF"): a phishing attachment that runs script
// when opened in hh.exe, and a container for the payload it drops. The
// directory (PMGL chunks) lists every file with its section: 0 is stored,
// 1 ("MSCompressed") one LZX stream reset every few frames (lzx.go). Every
// file but the format's own metadata (names starting with "::", "/#", "/$")
// becomes an item.

func isCHM(b []byte) bool {
	return len(b) >= 0x60 && bytes.Equal(b[:4], []byte("ITSF"))
}

type chmEntry struct {
	name           string
	section        int
	offset, length uint64
}

// encint reads CHM's variable-length integer (7 bits per byte, big-endian,
// high bit set on all but the last).
func encint(b []byte, p int) (uint64, int, bool) {
	var v uint64
	for i := 0; i < 9 && p < len(b); i++ {
		c := b[p]
		p++
		v = v<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, p, true
		}
	}
	return 0, p, false
}

func le64(b []byte, p int) uint64 {
	if p < 0 || p+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[p:])
}

func (s *state) chm(prefix string, data []byte, depth int) {
	if !isCHM(data) {
		return
	}
	version := binary.LittleEndian.Uint32(data[4:])
	dirOff, dirLen := le64(data, 0x48), le64(data, 0x50)
	content := dirOff + dirLen
	if version >= 3 {
		content = le64(data, 0x58)
	}
	if dirOff+0x54 > uint64(len(data)) || content > uint64(len(data)) {
		s.note("chm: header out of range")
		return
	}
	d := int(dirOff)
	if !bytes.Equal(data[d:d+4], []byte("ITSP")) {
		s.note("chm: no ITSP directory")
		return
	}
	hdrLen := int(binary.LittleEndian.Uint32(data[d+8:]))
	chunkSize := int(binary.LittleEndian.Uint32(data[d+0x10:]))
	nChunks := int(binary.LittleEndian.Uint32(data[d+0x2C:]))
	if chunkSize < 0x20 || chunkSize > 1<<16 || nChunks > 1<<16 {
		s.note("chm: bad directory")
		return
	}
	var entries []chmEntry
	for c := 0; c < nChunks; c++ {
		start := d + hdrLen + c*chunkSize
		if start+chunkSize > len(data) {
			break
		}
		chunk := data[start : start+chunkSize]
		if !bytes.Equal(chunk[:4], []byte("PMGL")) {
			continue // PMGI index chunks
		}
		end := chunkSize - int(binary.LittleEndian.Uint32(chunk[4:]))
		if end < 0x14 || end > chunkSize {
			end = chunkSize
		}
		for p := 0x14; p < end; {
			n, q, ok := encint(chunk, p)
			if !ok || n == 0 || q+int(n) > end {
				break
			}
			name := string(chunk[q : q+int(n)])
			q += int(n)
			sec, q2, ok1 := encint(chunk, q)
			off, q3, ok2 := encint(chunk, q2)
			length, q4, ok3 := encint(chunk, q3)
			if !ok1 || !ok2 || !ok3 {
				break
			}
			p = q4
			entries = append(entries, chmEntry{name: name, section: int(sec), offset: off, length: length})
		}
	}
	byName := map[string]chmEntry{}
	for _, e := range entries {
		byName[e.name] = e
	}
	stored := func(e chmEntry) []byte {
		a := content + e.offset
		if e.section != 0 || a > uint64(len(data)) || e.length > uint64(len(data))-a {
			return nil
		}
		return data[a : a+e.length]
	}
	var compressed []byte
	decompressed := false
	section1 := func() []byte {
		if decompressed {
			return compressed
		}
		decompressed = true
		compressed = s.chmSection1(byName, stored)
		return compressed
	}
	for _, e := range entries {
		if e.length == 0 || strings.HasPrefix(e.name, "::") || strings.HasPrefix(e.name, "/#") ||
			strings.HasPrefix(e.name, "/$") || strings.HasSuffix(e.name, "/") {
			continue
		}
		var b []byte
		switch e.section {
		case 0:
			b = stored(e)
		case 1:
			sec := section1()
			if e.offset <= uint64(len(sec)) && e.length <= uint64(len(sec))-e.offset {
				b = sec[e.offset : e.offset+e.length]
			}
		}
		if b == nil {
			continue
		}
		if !s.add(prefix, safeName(strings.TrimPrefix(e.name, "/"), "chm-file"), "chm", b, depth) {
			return
		}
	}
}

const chmResetTable = "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable"

// chmSection1 inflates the MSCompressed section (nil when it cannot).
func (s *state) chmSection1(byName map[string]chmEntry, stored func(chmEntry) []byte) []byte {
	ctl := stored(byName["::DataSpace/Storage/MSCompressed/ControlData"])
	rt := stored(byName[chmResetTable])
	in := stored(byName["::DataSpace/Storage/MSCompressed/Content"])
	if len(ctl) < 24 || !bytes.Equal(ctl[4:8], []byte("LZXC")) || len(rt) < 0x28 || len(in) == 0 {
		s.note("chm: compressed section without its LZX control data")
		return nil
	}
	ver := binary.LittleEndian.Uint32(ctl[8:])
	reset := uint64(binary.LittleEndian.Uint32(ctl[12:]))
	window := uint64(binary.LittleEndian.Uint32(ctl[16:]))
	if ver == 2 {
		reset *= lzxFrame
		window *= lzxFrame
	}
	if window == 0 || window&(window-1) != 0 || reset%lzxFrame != 0 {
		s.note("chm: unusual LZX window or reset interval")
		return nil
	}
	wbits := bits.TrailingZeros64(window)
	size := le64(rt, 0x10)
	if size == 0 || int64(size) > s.lim.EntrySize {
		s.note("chm: compressed section of %d bytes not opened (limit %d)", size, s.lim.EntrySize)
		return nil
	}
	out, err := lzxDecodeReset(in, wbits, int(size), int(reset/lzxFrame))
	if err != nil {
		s.note("chm: LZX: %v after %d of %d bytes", err, len(out), size)
	}
	return out
}
