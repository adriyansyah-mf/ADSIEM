package unpack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Compound files ([MS-CFB], "OLE2"): legacy Office documents (.doc, .xls,
// .ppt), the vbaProject.bin inside .docm/.xlsm, MSI packages and Outlook
// .msg files. What is pulled out:
//
//   - VBA macro source (vba.go), as text the YARA rules read: a macro
//     document was only recognised by its magic bytes before;
//   - packages embedded with "Insert object" (Ole10Native streams): the
//     file the user is lured to double-click;
//   - any stream that holds a program, a cabinet or a script (MSI custom
//     action DLLs in the Binary table, embedded cabinets).

var cfbMagic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

func isCFB(b []byte) bool { return len(b) >= 512 && bytes.Equal(b[:8], cfbMagic) }

const (
	cfbFree       = 0xFFFFFFFF
	cfbEndOfChain = 0xFFFFFFFE
	cfbMaxRegSect = 0xFFFFFFFA
	cfbNoStream   = 0xFFFFFFFF
)

type cfbEntry struct {
	name               string
	typ                byte // 1 storage, 2 stream, 5 root
	left, right, child uint32
	start              uint32
	size               uint64
}

type cfbFile struct {
	data        []byte
	shift       uint
	fat         []uint32
	miniFAT     []uint32
	miniStream  []byte
	cutoff      uint64
	entries     []cfbEntry
	paths       map[string]int // "Macros/VBA/dir" -> entry
	streamOrder []string
}

var errCFB = errors.New("cfb: malformed")

func (c *cfbFile) sector(n uint32) ([]byte, bool) {
	size := 1 << c.shift
	off := (int64(n) + 1) << c.shift
	if n > cfbMaxRegSect || off < 0 || off+int64(size) > int64(len(c.data)) {
		return nil, false
	}
	return c.data[off : off+int64(size)], true
}

// chain follows a sector chain in fat and returns the bytes, at most limit.
func (c *cfbFile) chain(fat []uint32, start uint32, read func(uint32) ([]byte, bool), limit int64) []byte {
	var out []byte
	steps := 0
	for n := start; n != cfbEndOfChain && n <= cfbMaxRegSect; {
		b, ok := read(n)
		if !ok || int(n) >= len(fat) || steps > len(fat) || int64(len(out)) > limit {
			break
		}
		out = append(out, b...)
		n = fat[n]
		steps++
	}
	return out
}

func parseCFB(data []byte) (*cfbFile, error) {
	if !isCFB(data) {
		return nil, errCFB
	}
	c := &cfbFile{data: data, paths: map[string]int{}}
	c.shift = uint(binary.LittleEndian.Uint16(data[0x1E:]))
	if c.shift != 9 && c.shift != 12 {
		return nil, errCFB
	}
	nFAT := binary.LittleEndian.Uint32(data[0x2C:])
	dirStart := binary.LittleEndian.Uint32(data[0x30:])
	c.cutoff = uint64(binary.LittleEndian.Uint32(data[0x38:]))
	miniStart := binary.LittleEndian.Uint32(data[0x3C:])
	difatStart := binary.LittleEndian.Uint32(data[0x44:])
	maxSectors := uint32(len(data) >> c.shift)
	if nFAT > maxSectors {
		return nil, errCFB
	}
	// the FAT's own sectors: 109 in the header, then the DIFAT chain
	var fatSectors []uint32
	for i := 0; i < 109 && uint32(len(fatSectors)) < nFAT; i++ {
		fatSectors = append(fatSectors, binary.LittleEndian.Uint32(data[0x4C+4*i:]))
	}
	per := (1 << c.shift) / 4
	for n, steps := difatStart, uint32(0); n <= cfbMaxRegSect && uint32(len(fatSectors)) < nFAT && steps < maxSectors; steps++ {
		b, ok := c.sector(n)
		if !ok {
			break
		}
		for i := 0; i < per-1 && uint32(len(fatSectors)) < nFAT; i++ {
			fatSectors = append(fatSectors, binary.LittleEndian.Uint32(b[4*i:]))
		}
		n = binary.LittleEndian.Uint32(b[4*(per-1):])
	}
	for _, s := range fatSectors {
		b, ok := c.sector(s)
		if !ok {
			continue
		}
		for i := 0; i < per; i++ {
			c.fat = append(c.fat, binary.LittleEndian.Uint32(b[4*i:]))
		}
	}
	if len(c.fat) == 0 {
		return nil, errCFB
	}
	dir := c.chain(c.fat, dirStart, c.sector, 64<<20)
	for off := 0; off+128 <= len(dir) && len(c.entries) < 1<<16; off += 128 {
		e := dir[off : off+128]
		nl := int(binary.LittleEndian.Uint16(e[0x40:]))
		if nl > 64 {
			nl = 64
		}
		u := make([]uint16, 0, 32)
		for i := 0; i+1 < nl; i += 2 {
			if v := binary.LittleEndian.Uint16(e[i:]); v != 0 {
				u = append(u, v)
			}
		}
		c.entries = append(c.entries, cfbEntry{
			name: string(utf16.Decode(u)), typ: e[0x42],
			left: binary.LittleEndian.Uint32(e[0x44:]), right: binary.LittleEndian.Uint32(e[0x48:]),
			child: binary.LittleEndian.Uint32(e[0x4C:]), start: binary.LittleEndian.Uint32(e[0x74:]),
			size: binary.LittleEndian.Uint64(e[0x78:]),
		})
	}
	if len(c.entries) == 0 || c.entries[0].typ != 5 {
		return nil, errCFB
	}
	if c.shift == 9 {
		for i := range c.entries {
			c.entries[i].size &= 0xFFFFFFFF // version 3: the high half is undefined
		}
	}
	root := c.entries[0]
	c.miniStream = c.chain(c.fat, root.start, c.sector, int64(root.size))
	c.miniFAT = nil
	if mf := c.chain(c.fat, miniStart, c.sector, 64<<20); len(mf) > 0 {
		for i := 0; i+4 <= len(mf); i += 4 {
			c.miniFAT = append(c.miniFAT, binary.LittleEndian.Uint32(mf[i:]))
		}
	}
	seen := map[uint32]bool{}
	c.walk(root.child, "", seen, 0)
	return c, nil
}

// walk visits the red-black tree of a storage's children in order.
func (c *cfbFile) walk(id uint32, dir string, seen map[uint32]bool, level int) {
	if id == cfbNoStream || int(id) >= len(c.entries) || seen[id] || level > 64 {
		return
	}
	seen[id] = true
	e := c.entries[id]
	c.walk(e.left, dir, seen, level+1)
	path := e.name
	if dir != "" {
		path = dir + "/" + e.name
	}
	switch e.typ {
	case 1:
		c.walk(e.child, path, seen, level+1)
	case 2:
		if _, dup := c.paths[path]; !dup {
			c.paths[path] = int(id)
			c.streamOrder = append(c.streamOrder, path)
		}
	}
	c.walk(e.right, dir, seen, level+1)
}

// stream returns a stream's content, at most limit bytes.
func (c *cfbFile) stream(path string, limit int64) ([]byte, bool) {
	id, ok := c.paths[path]
	if !ok {
		return nil, false
	}
	e := c.entries[id]
	if int64(e.size) > limit {
		return nil, false
	}
	var b []byte
	if e.size < c.cutoff {
		mini := func(n uint32) ([]byte, bool) {
			off := int64(n) << 6
			if off+64 > int64(len(c.miniStream)) {
				return nil, false
			}
			return c.miniStream[off : off+64], true
		}
		b = c.chain(c.miniFAT, e.start, mini, int64(e.size))
	} else {
		b = c.chain(c.fat, e.start, c.sector, int64(e.size))
	}
	if uint64(len(b)) < e.size {
		return b, len(b) > 0
	}
	return b[:e.size], true
}

func (s *state) cfb(prefix string, data []byte, depth int) {
	c, err := parseCFB(data)
	if err != nil {
		s.note("ole: %v", err)
		return
	}
	// VBA macros: one text item per module
	for _, m := range c.vbaModules(s.lim.EntrySize) {
		if !s.add(prefix, m.name, "vba", m.code, depth) {
			return
		}
	}
	for _, p := range c.streamOrder {
		base := p[strings.LastIndexByte(p, '/')+1:]
		if strings.Contains(p, "VBA/") || base == "dir" || strings.HasPrefix(base, "_VBA_PROJECT") {
			continue // the macro storage: read above
		}
		b, ok := c.stream(p, s.lim.EntrySize)
		if !ok || len(b) == 0 {
			continue
		}
		if base == "\x01Ole10Native" {
			if name, body := ole10Native(b); body != nil {
				if !s.add(prefix, safeName(name, "package"+sniffExt(body)), "ole_package", body, depth) {
					return
				}
				continue
			}
		}
		// programs, cabinets, scripts and nested containers; not the
		// document text, pictures and tables
		if peSize(b) > 0 || isCAB(b) || isCFB(b) || isLNK(b) || Kind(b) == "zip" || textRun(b, 1<<20) != nil {
			if !s.add(prefix, safeName(p, fmt.Sprintf("stream-%d", len(s.res.Items))), "ole", b, depth) {
				return
			}
		}
	}
}

// ole10Native reads an embedded package: size, flags, label, original path,
// 4 reserved bytes, temp path (length-prefixed), then the file.
func ole10Native(b []byte) (name string, data []byte) {
	if len(b) < 12 {
		return "", nil
	}
	p := 6 // total size, flags
	cstr := func() (string, bool) {
		i := bytes.IndexByte(b[p:], 0)
		if i < 0 || i > 1024 {
			return "", false
		}
		v := string(b[p : p+i])
		p += i + 1
		return v, true
	}
	label, ok := cstr()
	if !ok {
		return "", nil
	}
	if _, ok = cstr(); !ok { // original path
		return "", nil
	}
	p += 4 // reserved
	if p+4 > len(b) {
		return "", nil
	}
	tl := int(binary.LittleEndian.Uint32(b[p:]))
	p += 4
	if tl < 0 || tl > 1024 || p+tl+4 > len(b) {
		return "", nil
	}
	p += tl
	n := int(binary.LittleEndian.Uint32(b[p:]))
	p += 4
	if n <= 0 || p+n > len(b) {
		return "", nil
	}
	return label, b[p : p+n]
}

// safeName keeps a stream or package name printable and short.
func safeName(name, fallback string) string {
	var sb strings.Builder
	for _, r := range name {
		if r < 0x20 || r == '|' || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
		if sb.Len() > 120 {
			break
		}
	}
	if sb.Len() == 0 {
		return fallback
	}
	return sb.String()
}
