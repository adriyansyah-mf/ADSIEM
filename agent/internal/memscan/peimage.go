package memscan

import (
	"encoding/binary"
	"errors"
	"sort"
)

// A program image as the loader would map it, read from disk: the reference
// for what a module's code in another process should be. Two checks use it:
// the AMSI/ETW patch check in 32-bit (WOW64) processes, where the agent
// cannot load the 32-bit DLLs itself, and module stomping, where a loaded
// DLL's code was overwritten with other code (a payload hiding in an image
// that looks legitimate).

type imageSection struct {
	va, vsize, raw, rawSize uint32
	exec                    bool
}

type diskImage struct {
	data          []byte
	is64          bool
	imageBase     uint64
	sizeOfImage   uint32
	timeDateStamp uint32
	sections      []imageSection
	relocs        []uint32 // RVAs of relocated slots, sorted
	exports       map[string]uint32
}

var errBadImage = errors.New("memscan: not a usable PE image")

func u16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func u32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

// parseImage reads the headers, sections, exports and relocations.
func parseImage(b []byte) (*diskImage, error) {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return nil, errBadImage
	}
	pe := int(u32(b, 0x3C))
	if pe <= 0 || pe+24 > len(b) || string(b[pe:pe+4]) != "PE\x00\x00" {
		return nil, errBadImage
	}
	coff := pe + 4
	nsec := int(u16(b, coff+2))
	optSize := int(u16(b, coff+16))
	opt := coff + 20
	if optSize < 96 || opt+optSize > len(b) {
		return nil, errBadImage
	}
	img := &diskImage{data: b, timeDateStamp: u32(b, coff+4), exports: map[string]uint32{}}
	var dd int
	switch u16(b, opt) {
	case 0x10b:
		img.imageBase = uint64(u32(b, opt+28))
		dd = opt + 96
	case 0x20b:
		img.is64 = true
		img.imageBase = uint64(u32(b, opt+24)) | uint64(u32(b, opt+28))<<32
		dd = opt + 112
	default:
		return nil, errBadImage
	}
	img.sizeOfImage = u32(b, opt+56)
	sec := opt + optSize
	if nsec == 0 || nsec > 96 || sec+nsec*40 > len(b) {
		return nil, errBadImage
	}
	for i := 0; i < nsec; i++ {
		s := sec + i*40
		img.sections = append(img.sections, imageSection{
			vsize: u32(b, s+8), va: u32(b, s+12), rawSize: u32(b, s+16), raw: u32(b, s+20),
			exec: u32(b, s+36)&0x20000000 != 0,
		})
	}
	ndirs := (optSize - (dd - opt)) / 8
	dir := func(i int) (uint32, uint32) {
		if i >= ndirs {
			return 0, 0
		}
		return u32(b, dd+i*8), u32(b, dd+i*8+4)
	}
	if rva, size := dir(0); rva != 0 && size != 0 {
		img.readExports(rva)
	}
	if rva, size := dir(5); rva != 0 && size != 0 {
		img.readRelocs(rva, size)
	}
	return img, nil
}

// off maps an RVA to a file offset (-1: not in the file).
func (d *diskImage) off(rva uint32) int {
	for _, s := range d.sections {
		size := s.rawSize
		if s.vsize != 0 && s.vsize < size {
			size = s.vsize
		}
		if rva >= s.va && rva < s.va+size {
			o := int(s.raw) + int(rva-s.va)
			if o < len(d.data) {
				return o
			}
			return -1
		}
	}
	return -1
}

func (d *diskImage) readExports(rva uint32) {
	e := d.off(rva)
	if e < 0 {
		return
	}
	nNames := int(u32(d.data, e+24))
	funcs, names, ords := d.off(u32(d.data, e+28)), d.off(u32(d.data, e+32)), d.off(u32(d.data, e+36))
	if funcs < 0 || names < 0 || ords < 0 || nNames > 1<<16 {
		return
	}
	for i := 0; i < nNames; i++ {
		no := d.off(u32(d.data, names+4*i))
		if no < 0 {
			continue
		}
		end := no
		for end < len(d.data) && d.data[end] != 0 && end-no < 256 {
			end++
		}
		ord := int(u16(d.data, ords+2*i))
		d.exports[string(d.data[no:end])] = u32(d.data, funcs+4*ord)
	}
}

func (d *diskImage) readRelocs(rva, size uint32) {
	o := d.off(rva)
	if o < 0 {
		return
	}
	end := o + int(size)
	if end > len(d.data) {
		end = len(d.data)
	}
	for o+8 <= end {
		page, block := u32(d.data, o), int(u32(d.data, o+4))
		if block < 8 || o+block > end {
			break
		}
		for p := o + 8; p+2 <= o+block; p += 2 {
			e := u16(d.data, p)
			switch e >> 12 {
			case 3, 10: // HIGHLOW, DIR64
				d.relocs = append(d.relocs, page+uint32(e&0xfff))
			}
		}
		o += block
	}
	sort.Slice(d.relocs, func(i, j int) bool { return d.relocs[i] < d.relocs[j] })
}

func (d *diskImage) execSections() []imageSection {
	var out []imageSection
	for _, s := range d.sections {
		if s.exec {
			out = append(out, s)
		}
	}
	return out
}

// bytesAt is what n bytes at rva hold once the loader mapped the image at
// base: the file's bytes with every relocated slot moved by base-ImageBase.
// Bytes past the file's data are zero, as the loader leaves them.
func (d *diskImage) bytesAt(rva, n uint32, base uint64) []byte {
	out := make([]byte, n)
	for i := uint32(0); i < n; {
		o := d.off(rva + i)
		if o < 0 {
			i++
			continue
		}
		k := copy(out[i:], d.data[o:])
		// stop at a section end: the next RVA may map elsewhere
		for j := uint32(0); j < uint32(k); j++ {
			if d.off(rva+i+j) != o+int(j) {
				k = int(j)
				break
			}
		}
		if k == 0 {
			k = 1
		}
		i += uint32(k)
	}
	delta := base - d.imageBase
	if delta == 0 {
		return out
	}
	width := uint32(4)
	if d.is64 {
		width = 8
	}
	start := sort.Search(len(d.relocs), func(i int) bool { return d.relocs[i]+width > rva })
	for _, r := range d.relocs[start:] {
		if r >= rva+n {
			break
		}
		// the whole slot, from the file, relocated; then the part inside the window
		slot := make([]byte, width)
		for j := uint32(0); j < width; j++ {
			if o := d.off(r + j); o >= 0 {
				slot[j] = d.data[o]
			}
		}
		if d.is64 {
			binary.LittleEndian.PutUint64(slot, binary.LittleEndian.Uint64(slot)+delta)
		} else {
			binary.LittleEndian.PutUint32(slot, binary.LittleEndian.Uint32(slot)+uint32(delta))
		}
		for j := uint32(0); j < width; j++ {
			if p := r + j; p >= rva && p < rva+n {
				out[p-rva] = slot[j]
			}
		}
	}
	return out
}

// diffRun compares a and b: the longest stretch of changes (equal bytes in
// gaps of up to 8 do not break it) and the number of differing bytes. A
// hooking product's patch is a few short stretches; code written over a
// module is one long one.
func diffRun(a, b []byte) (longest, total int) {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	start, last := -1, -1
	for i := 0; i < n; i++ {
		if a[i] == b[i] {
			continue
		}
		total++
		if start < 0 || i-last > 9 {
			start = i
		}
		last = i
		if l := last - start + 1; l > longest {
			longest = l
		}
	}
	return longest, total
}
