package unpack

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// OneNote sections (.one): files dropped onto a page are stored whole in
// FileDataStoreObject structures ([MS-ONESTORE] 2.6.13): a header GUID, the
// length, 12 bytes of padding, the data and a footer GUID. Malicious
// notebooks embed an .hta, .bat, .cmd, .vbs or .exe behind a "double-click
// to view" picture. Names are kept elsewhere in the revision store, so the
// files are named by what they hold.

var (
	oneMagic      = []byte{0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3}
	oneFileHeader = []byte{0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC}
)

func isOneNote(b []byte) bool { return len(b) >= 16 && bytes.Equal(b[:16], oneMagic) }

// sniffExt names an embedded file by its content.
func sniffExt(b []byte) string {
	switch {
	case peSize(b) > 0:
		return ".exe"
	case isLNK(b):
		return ".lnk"
	case len(b) >= 4 && bytes.Equal(b[:4], []byte("PK\x03\x04")):
		return ".zip"
	case len(b) >= 4 && bytes.Equal(b[:4], []byte{0xD0, 0xCF, 0x11, 0xE0}):
		return ".ole"
	case looksHTML(b):
		return ".hta"
	case textRun(b, 1<<20) != nil:
		return ".txt"
	}
	return ".bin"
}

func (s *state) onenote(prefix string, data []byte, depth int) {
	n := 0
	for off := 16; off+36 <= len(data); {
		i := bytes.Index(data[off:], oneFileHeader)
		if i < 0 {
			break
		}
		start := off + i
		size := binary.LittleEndian.Uint64(data[start+16:])
		body := start + 36
		if size == 0 || size > uint64(len(data)-body) {
			off = start + 16
			continue
		}
		if int64(size) > s.lim.EntrySize {
			s.note("onenote: embedded file of %d bytes left out", size)
			off = body
			continue
		}
		b := data[body : body+int(size)]
		n++
		if !s.add(prefix, fmt.Sprintf("onenote-embedded-%d%s", n, sniffExt(b)), "onenote", b, depth) {
			return
		}
		off = body + int(size)
	}
	if n == 0 {
		s.note("onenote: no embedded files")
	}
}
