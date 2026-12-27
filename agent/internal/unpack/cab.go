package unpack

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
)

// Cabinet files ([MS-CAB]): delivered on their own, inside MSI packages and
// OneNote packages, and unpacked by expand.exe/extrac32.exe in living-off-
// the-land chains. Stored and MSZIP folders are read (MSZIP: one deflate
// block per data block, each primed with the previous 32 KiB). LZX and
// Quantum folders are reported in the notes and left closed.

func isCAB(b []byte) bool {
	return len(b) >= 36 && bytes.Equal(b[:4], []byte("MSCF")) && binary.LittleEndian.Uint32(b[4:]) == 0
}

type cabFolder struct {
	dataOff  int
	nData    int
	compress uint16
	window   int // LZX: log2 of the window size
}

func (s *state) cab(prefix string, data []byte, depth int) {
	if !isCAB(data) {
		return
	}
	coffFiles := int(binary.LittleEndian.Uint32(data[16:]))
	nFolders := int(binary.LittleEndian.Uint16(data[26:]))
	nFiles := int(binary.LittleEndian.Uint16(data[28:]))
	flags := binary.LittleEndian.Uint16(data[30:])
	p := 36
	var folderRes, dataRes int
	if flags&0x4 != 0 { // reserve fields present
		if p+4 > len(data) {
			return
		}
		hdrRes := int(binary.LittleEndian.Uint16(data[p:]))
		folderRes, dataRes = int(data[p+2]), int(data[p+3])
		p += 4 + hdrRes
	}
	skipStr := func() {
		if i := bytes.IndexByte(data[min(p, len(data)):], 0); i >= 0 {
			p += i + 1
		} else {
			p = len(data)
		}
	}
	if flags&0x1 != 0 { // previous cabinet, disk
		skipStr()
		skipStr()
	}
	if flags&0x2 != 0 { // next cabinet, disk
		skipStr()
		skipStr()
	}
	var folders []cabFolder
	for i := 0; i < nFolders && p+8 <= len(data); i++ {
		folders = append(folders, cabFolder{
			dataOff:  int(binary.LittleEndian.Uint32(data[p:])),
			nData:    int(binary.LittleEndian.Uint16(data[p+4:])),
			compress: binary.LittleEndian.Uint16(data[p+6:]) & 0x0F,
			window:   int(binary.LittleEndian.Uint16(data[p+6:])>>8) & 0x1F,
		})
		p += 8 + folderRes
	}
	decoded := map[int][]byte{}
	folder := func(i int) []byte {
		if b, ok := decoded[i]; ok {
			return b
		}
		b := s.cabFolder(data, folders[i], dataRes)
		decoded[i] = b
		return b
	}
	p = coffFiles
	for i := 0; i < nFiles && p+16 <= len(data); i++ {
		size := int(binary.LittleEndian.Uint32(data[p:]))
		off := int(binary.LittleEndian.Uint32(data[p+4:]))
		fi := int(binary.LittleEndian.Uint16(data[p+8:]))
		p += 16
		end := bytes.IndexByte(data[p:], 0)
		if end < 0 {
			return
		}
		name := string(data[p : p+end])
		p += end + 1
		if fi >= len(folders) {
			continue // continued from or to another cabinet
		}
		b := folder(fi)
		if b == nil || off < 0 || size <= 0 || off+size > len(b) {
			continue
		}
		if !s.add(prefix, safeName(name, "cab-file"), "cab", b[off:off+size], depth) {
			return
		}
	}
}

// cabFolder decodes one folder's data blocks; nil when its compression is
// not supported or the data is broken.
func (s *state) cabFolder(data []byte, f cabFolder, dataRes int) []byte {
	if f.compress == 3 {
		return s.cabLZX(data, f, dataRes)
	}
	if f.compress != 0 && f.compress != 1 {
		s.note("cab: folder compressed with Quantum, not opened")
		return nil
	}
	var out []byte
	p := f.dataOff
	for i := 0; i < f.nData; i++ {
		if p+8 > len(data) {
			return out
		}
		cb := int(binary.LittleEndian.Uint16(data[p+4:]))
		ucb := int(binary.LittleEndian.Uint16(data[p+6:]))
		p += 8 + dataRes
		if p+cb > len(data) || int64(len(out)+ucb) > s.lim.EntrySize {
			s.note("cab: folder cut off or larger than %d bytes", s.lim.EntrySize)
			return out
		}
		blk := data[p : p+cb]
		p += cb
		if f.compress == 0 {
			out = append(out, blk...)
			continue
		}
		if len(blk) < 2 || blk[0] != 'C' || blk[1] != 'K' {
			s.note("cab: MSZIP block without its CK signature")
			return out
		}
		dict := out[max(0, len(out)-32768):]
		r := flate.NewReaderDict(bytes.NewReader(blk[2:]), dict)
		b, err := io.ReadAll(io.LimitReader(r, int64(ucb)+1))
		r.Close()
		if err != nil && len(b) < ucb {
			s.note("cab: %v", err)
			return out
		}
		out = append(out, b[:min(len(b), ucb)]...)
	}
	return out
}

// cabLZX joins an LZX folder's data blocks (one 32 KiB frame each) and
// inflates them (lzx.go).
func (s *state) cabLZX(data []byte, f cabFolder, dataRes int) []byte {
	var in []byte
	total := 0
	p := f.dataOff
	for i := 0; i < f.nData; i++ {
		if p+8 > len(data) {
			break
		}
		cb := int(binary.LittleEndian.Uint16(data[p+4:]))
		ucb := int(binary.LittleEndian.Uint16(data[p+6:]))
		p += 8 + dataRes
		if p+cb > len(data) {
			break
		}
		in = append(in, data[p:p+cb]...)
		total += ucb
		p += cb
	}
	if int64(total) > s.lim.EntrySize {
		s.note("cab: LZX folder larger than %d bytes", s.lim.EntrySize)
		return nil
	}
	out, err := lzxDecode(in, f.window, total)
	if err != nil {
		s.note("cab: LZX folder: %v after %d of %d bytes", err, len(out), total)
	}
	return out
}
