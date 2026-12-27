package unpack

import (
	"bytes"
	"encoding/binary"
	"strings"
)

// VBA macros ([MS-OVBA]): a project storage (usually "VBA", under "Macros"
// in Word or "_VBA_PROJECT_CUR" in Excel) holds a compressed "dir" stream
// that lists the modules and, for each, the stream holding it and where its
// compressed source starts. The source is what the YARA rules need: the
// p-code next to it differs per Office version.

type vbaModule struct {
	name string // "vba/<module stream>.bas"
	code []byte
}

// ovbaDecompress decodes a CompressedContainer (2.4.1): a 0x01 signature,
// then chunks of up to 4096 decompressed bytes, each literal or LZ77-like
// copy tokens whose offset/length split depends on the position in the
// chunk. At most limit bytes are produced.
func ovbaDecompress(b []byte, limit int) ([]byte, bool) {
	if len(b) == 0 || b[0] != 0x01 {
		return nil, false
	}
	out := make([]byte, 0, min(len(b)*3, limit))
	p := 1
	for p+2 <= len(b) && len(out) < limit {
		hdr := binary.LittleEndian.Uint16(b[p:])
		size := int(hdr&0x0FFF) + 3
		if (hdr>>12)&0x7 != 0x3 {
			return out, len(out) > 0
		}
		end := min(p+size, len(b))
		chunkStart := len(out)
		q := p + 2
		if hdr&0x8000 == 0 { // raw chunk: 4096 bytes as they are
			n := min(4096, len(b)-q)
			out = append(out, b[q:q+n]...)
			p = q + 4096
			continue
		}
		for q < end && len(out) < limit {
			flags := b[q]
			q++
			for bit := 0; bit < 8 && q < end; bit++ {
				if flags&(1<<bit) == 0 {
					out = append(out, b[q])
					q++
					continue
				}
				if q+2 > end {
					q = end
					break
				}
				tok := int(binary.LittleEndian.Uint16(b[q:]))
				q += 2
				diff := len(out) - chunkStart
				bits := 4
				for (1 << bits) < diff {
					bits++
				}
				if bits > 12 {
					bits = 12
				}
				lenMask := 0xFFFF >> bits
				length := tok&lenMask + 3
				offset := (tok >> (16 - bits)) + 1
				src := len(out) - offset
				if src < chunkStart || src < 0 {
					return out, len(out) > 0
				}
				for i := 0; i < length && len(out) < limit; i++ {
					out = append(out, out[src+i])
				}
			}
		}
		p = end
	}
	return out, len(out) > 0
}

// vbaModules finds every VBA project in the file and returns its modules'
// source. A dir stream that does not parse falls back to searching the
// project's streams for compressed source ("Attribute VB_").
func (c *cfbFile) vbaModules(limit int64) []vbaModule {
	var out []vbaModule
	seen := map[string]bool{}
	for _, p := range c.streamOrder {
		if !(p == "dir" || strings.HasSuffix(p, "/dir")) {
			continue
		}
		storage := strings.TrimSuffix(strings.TrimSuffix(p, "dir"), "/")
		raw, ok := c.stream(p, limit)
		if !ok {
			continue
		}
		dir, ok := ovbaDecompress(raw, 4<<20)
		if !ok {
			continue
		}
		mods := vbaDir(dir)
		for _, m := range mods {
			sp := m.stream
			if storage != "" {
				sp = storage + "/" + m.stream
			}
			b, ok := c.stream(sp, limit)
			if !ok || m.offset >= len(b) {
				continue
			}
			if code, ok := ovbaDecompress(b[m.offset:], int(limit)); ok && !seen[sp] {
				seen[sp] = true
				out = append(out, vbaModule{name: "vba/" + safeName(m.stream, "module") + ".bas", code: code})
			}
		}
		if len(mods) == 0 { // fallback: look for the source in the project's streams
			for _, q := range c.streamOrder {
				if !strings.HasPrefix(q, storage+"/") || q == p || seen[q] {
					continue
				}
				b, ok := c.stream(q, limit)
				if !ok {
					continue
				}
				if code := findVBASource(b, int(limit)); code != nil {
					seen[q] = true
					out = append(out, vbaModule{name: "vba/" + safeName(q[len(storage)+1:], "module") + ".bas", code: code})
				}
			}
		}
	}
	return out
}

type vbaModRef struct {
	stream string
	offset int
}

// vbaDir reads the module records of a decompressed dir stream (2.3.4.2):
// records are id (2), size (4), data; PROJECTVERSION (0x0009) is the
// exception, with 6 bytes of data after a size of 4.
func vbaDir(d []byte) []vbaModRef {
	var mods []vbaModRef
	var cur vbaModRef
	have := false
	for p := 0; p+6 <= len(d); {
		id := binary.LittleEndian.Uint16(d[p:])
		size := int(binary.LittleEndian.Uint32(d[p+2:]))
		p += 6
		if id == 0x0009 {
			p += 6
			continue
		}
		if size < 0 || p+size > len(d) {
			break
		}
		v := d[p : p+size]
		switch id {
		case 0x001A: // MODULESTREAMNAME (MBCS)
			cur.stream, have = string(v), true
		case 0x0032: // its Unicode form: preferred when present
			if u := utf16le(v); u != "" {
				cur.stream = u
			}
		case 0x0031: // MODULEOFFSET
			if len(v) >= 4 {
				cur.offset = int(binary.LittleEndian.Uint32(v))
			}
		case 0x002B: // module terminator
			if have && cur.stream != "" {
				mods = append(mods, cur)
			}
			cur, have = vbaModRef{}, false
		}
		p += size
	}
	return mods
}

func utf16le(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(binary.LittleEndian.Uint16(b[i:]))
		if r == 0 {
			break
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// findVBASource tries the compressed containers in a module stream (after
// its p-code) and returns the one that decodes to VBA source.
func findVBASource(b []byte, limit int) []byte {
	tries := 0
	for i := 0; i+3 < len(b) && tries < 2000; i++ {
		if b[i] != 0x01 || (binary.LittleEndian.Uint16(b[i+1:])>>12)&0x7 != 0x3 {
			continue
		}
		tries++
		if code, ok := ovbaDecompress(b[i:], limit); ok && bytes.HasPrefix(code, []byte("Attribute VB_")) {
			return code
		}
	}
	return nil
}
