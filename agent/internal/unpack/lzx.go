package unpack

import (
	"encoding/binary"
	"errors"
)

// LZX decompression as cabinets (and CHM files) use it ([MS-PATCH] LZX
// DELTA without the delta part; the same algorithm libmspack's lzxd
// implements): an LZ77 window of 2^15..2^21 bytes, Huffman-coded literals
// and matches in verbatim, aligned-offset and uncompressed blocks, three
// repeated offsets, output in 32 KiB frames after each of which the bit
// stream is realigned, and the Intel E8 call translation undone on output.
// Tested against cabinets Windows' makecab wrote (testdata/*_lzx*.cab).

const (
	lzxFrame       = 32768
	lzxMinMatch    = 2
	lzxNumChars    = 256
	lzxPretree     = 20
	lzxLengthSyms  = 249
	lzxAlignedSyms = 8
	lzxMaxBits     = 16
)

var errLZX = errors.New("lzx: corrupt data")

var lzxPositionSlots = map[int]int{15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

var lzxExtraBits, lzxPositionBase [51]uint32

func init() {
	j := uint32(0)
	for i := 0; i < 51; i += 2 {
		lzxExtraBits[i] = j
		if i+1 < 51 {
			lzxExtraBits[i+1] = j
		}
		if i != 0 && j < 17 {
			j++
		}
	}
	for i := 0; i < 51; i++ {
		if i >= 36 {
			lzxExtraBits[i] = 17
		}
	}
	base := uint32(0)
	for i := 0; i < 51; i++ {
		lzxPositionBase[i] = base
		base += 1 << lzxExtraBits[i]
	}
}

// bits reads 16-bit little-endian words, most significant bit first; past
// the end it reads zeros (a truncated stream then fails on its own checks).
type lzxBits struct {
	in   []byte
	pos  int
	buf  uint64
	left uint
}

func (b *lzxBits) fill(n uint) {
	for b.left < n {
		var w uint16
		if b.pos+1 < len(b.in) {
			w = binary.LittleEndian.Uint16(b.in[b.pos:])
		}
		b.pos += 2
		b.buf |= uint64(w) << (48 - b.left)
		b.left += 16
	}
}

func (b *lzxBits) peek(n uint) uint32 {
	b.fill(n)
	return uint32(b.buf >> (64 - n))
}

func (b *lzxBits) drop(n uint) {
	b.buf <<= n
	b.left -= n
}

func (b *lzxBits) read(n uint) uint32 {
	if n == 0 {
		return 0
	}
	v := b.peek(n)
	b.drop(n)
	return v
}

func (b *lzxBits) overrun() bool { return b.pos > len(b.in)+4 }

// huff is a canonical Huffman code as a full lookup table on 16 bits.
type huff struct {
	table []uint16 // index: the next 16 bits; value: symbol<<5 | length
	empty bool
}

func buildHuff(lens []byte) (huff, error) {
	var count [lzxMaxBits + 1]int
	for _, l := range lens {
		count[l]++
	}
	count[0] = 0
	used := 0
	for l := 1; l <= lzxMaxBits; l++ {
		used += count[l]
	}
	if used == 0 {
		return huff{empty: true}, nil
	}
	var next [lzxMaxBits + 2]uint32
	code := uint32(0)
	for l := 1; l <= lzxMaxBits; l++ {
		code = (code + uint32(count[l-1])) << 1
		next[l] = code
	}
	// overfull codes are corrupt; incomplete ones are allowed (unused space)
	space := 0
	for l := 1; l <= lzxMaxBits; l++ {
		space += count[l] << (lzxMaxBits - l)
	}
	if space > 1<<lzxMaxBits {
		return huff{}, errLZX
	}
	t := make([]uint16, 1<<lzxMaxBits)
	for i := range t {
		t[i] = 0xFFFF
	}
	for sym, l := range lens {
		if l == 0 {
			continue
		}
		c := next[l]
		next[l]++
		start := c << (lzxMaxBits - uint(l))
		n := uint32(1) << (lzxMaxBits - uint(l))
		for k := uint32(0); k < n; k++ {
			t[start+k] = uint16(sym)<<5 | uint16(l)
		}
	}
	return huff{table: t}, nil
}

func (h *huff) decode(b *lzxBits) (int, error) {
	if h.empty {
		return 0, errLZX
	}
	e := h.table[b.peek(lzxMaxBits)]
	if e == 0xFFFF {
		return 0, errLZX
	}
	b.drop(uint(e & 31))
	return int(e >> 5), nil
}

// readLens updates lens[first:last] from a pretree-coded delta list.
func readLens(b *lzxBits, lens []byte, first, last int) error {
	var pre [lzxPretree]byte
	for i := range pre {
		pre[i] = byte(b.read(4))
	}
	pt, err := buildHuff(pre[:])
	if err != nil {
		return err
	}
	for x := first; x < last; {
		z, err := pt.decode(b)
		if err != nil {
			return err
		}
		switch {
		case z == 17:
			for n := int(b.read(4)) + 4; n > 0 && x < last; n-- {
				lens[x] = 0
				x++
			}
		case z == 18:
			for n := int(b.read(5)) + 20; n > 0 && x < last; n-- {
				lens[x] = 0
				x++
			}
		case z == 19:
			n := int(b.read(1)) + 4
			z2, err := pt.decode(b)
			if err != nil {
				return err
			}
			if z2 > 16 {
				return errLZX
			}
			v := (int(lens[x]) - z2 + 17) % 17
			for ; n > 0 && x < last; n-- {
				lens[x] = byte(v)
				x++
			}
		case z < 17:
			lens[x] = byte((int(lens[x]) - z + 17) % 17)
			x++
		default:
			return errLZX
		}
	}
	return nil
}

// lzxDecode inflates a whole LZX stream (a cabinet folder's data blocks
// joined) of window 2^wbits into size bytes.
func lzxDecode(in []byte, wbits, size int) ([]byte, error) { return lzxDecodeReset(in, wbits, size, 0) }

// lzxDecodeReset is lzxDecode for streams whose state is reset every
// resetFrames frames (CHM: the LZXC reset interval; 0: never): the trees,
// the repeated offsets and the Intel header start over.
func lzxDecodeReset(in []byte, wbits, size, resetFrames int) ([]byte, error) {
	slots, ok := lzxPositionSlots[wbits]
	if !ok || size <= 0 || len(in) == 0 {
		return nil, errLZX
	}
	wsize := 1 << wbits
	window := make([]byte, wsize)
	mainSyms := lzxNumChars + slots*8
	mainLens := make([]byte, mainSyms)
	lenLens := make([]byte, lzxLengthSyms)
	alignLens := make([]byte, lzxAlignedSyms)
	var mainT, lenT, alignT huff

	b := &lzxBits{in: in}
	var intelSize int32
	if b.read(1) == 1 {
		hi, lo := b.read(16), b.read(16)
		intelSize = int32(hi<<16 | lo)
	}
	intelStarted := false
	r0, r1, r2 := uint32(1), uint32(1), uint32(1)
	blockType, blockRemaining, blockLength := 0, 0, 0
	out := make([]byte, 0, size)
	wpos, fpos := 0, 0 // window position, start of the current frame

	for frame := 0; len(out) < size; frame++ {
		if resetFrames > 0 && frame > 0 && frame%resetFrames == 0 {
			if blockRemaining != 0 {
				return out, errLZX
			}
			if blockType == 3 && blockLength&1 == 1 {
				b.pos++
			}
			clear(mainLens)
			clear(lenLens)
			r0, r1, r2 = 1, 1, 1
			blockType = 0
			intelSize = 0
			if b.read(1) == 1 {
				hi, lo := b.read(16), b.read(16)
				intelSize = int32(hi<<16 | lo)
			}
		}
		frameSize := min(lzxFrame, size-len(out))
		frameStart := fpos
		frameEnd := fpos + frameSize
		for wpos < frameEnd {
			if b.overrun() {
				return out, errLZX
			}
			if blockRemaining == 0 {
				if blockType == 3 && blockLength&1 == 1 {
					b.pos++ // the pad byte after an odd uncompressed block
				}
				if blockType == 3 { // back to the bit stream
					b.buf, b.left = 0, 0
				}
				blockType = int(b.read(3))
				hi, lo := b.read(16), b.read(8)
				blockLength = int(hi<<8 | lo)
				blockRemaining = blockLength
				switch blockType {
				case 2:
					for i := range alignLens {
						alignLens[i] = byte(b.read(3))
					}
					var err error
					if alignT, err = buildHuff(alignLens); err != nil {
						return out, err
					}
					fallthrough
				case 1:
					if err := readLens(b, mainLens, 0, lzxNumChars); err != nil {
						return out, err
					}
					if err := readLens(b, mainLens, lzxNumChars, mainSyms); err != nil {
						return out, err
					}
					var err error
					if mainT, err = buildHuff(mainLens); err != nil {
						return out, err
					}
					if mainLens[0xE8] != 0 {
						intelStarted = true
					}
					if err := readLens(b, lenLens, 0, lzxLengthSyms); err != nil {
						return out, err
					}
					if lenT, err = buildHuff(lenLens); err != nil {
						return out, err
					}
				case 3:
					intelStarted = true
					// align to the input bytes: 1 to 16 bits are skipped (libmspack
					// does the same, and Windows writes it so)
					if b.left == 0 {
						b.fill(16)
					}
					b.buf, b.left = 0, 0
					if b.pos+12 > len(b.in) {
						return out, errLZX
					}
					r0 = binary.LittleEndian.Uint32(b.in[b.pos:])
					r1 = binary.LittleEndian.Uint32(b.in[b.pos+4:])
					r2 = binary.LittleEndian.Uint32(b.in[b.pos+8:])
					b.pos += 12
				default:
					return out, errLZX
				}
				if blockLength == 0 {
					return out, errLZX
				}
			}
			run := min(blockRemaining, frameEnd-wpos)
			switch blockType {
			case 3:
				if b.pos+run > len(b.in) || wpos+run > wsize {
					return out, errLZX
				}
				copy(window[wpos:], b.in[b.pos:b.pos+run])
				b.pos += run
				wpos += run
				blockRemaining -= run
			case 1, 2:
				for run > 0 {
					sym, err := mainT.decode(b)
					if err != nil {
						return out, err
					}
					if sym < lzxNumChars {
						if wpos >= wsize {
							return out, errLZX
						}
						window[wpos] = byte(sym)
						wpos++
						run--
						blockRemaining--
						continue
					}
					sym -= lzxNumChars
					length := sym & 7
					if length == 7 {
						extra, err := lenT.decode(b)
						if err != nil {
							return out, err
						}
						length += extra
					}
					length += lzxMinMatch
					slot := uint32(sym >> 3)
					var off uint32
					switch {
					case slot == 0:
						off = r0
					case slot == 1:
						off = r1
						r1, r0 = r0, off
					case slot == 2:
						off = r2
						r2, r0 = r0, off
					default:
						extra := lzxExtraBits[slot]
						off = lzxPositionBase[slot] - 2
						if blockType == 2 {
							switch {
							case extra > 3:
								off += b.read(uint(extra-3)) << 3
								a, err := alignT.decode(b)
								if err != nil {
									return out, err
								}
								off += uint32(a)
							case extra == 3:
								a, err := alignT.decode(b)
								if err != nil {
									return out, err
								}
								off += uint32(a)
							case extra > 0:
								off += b.read(uint(extra))
							default:
								off = 1
							}
						} else if slot == 3 {
							off = 1
						} else {
							off += b.read(uint(extra))
						}
						r2, r1, r0 = r1, r0, off
					}
					if wpos+length > wsize || off == 0 || int(off) > wsize {
						return out, errLZX
					}
					src := wpos - int(off)
					if src < 0 {
						src += wsize
					}
					for k := 0; k < length; k++ {
						window[wpos+k] = window[(src+k)&(wsize-1)]
					}
					wpos += length
					run -= length
					blockRemaining -= length
					if blockRemaining < 0 {
						return out, errLZX
					}
				}
			}
		}
		chunk := append([]byte(nil), window[frameStart:frameEnd]...)
		if intelStarted && intelSize != 0 && frame < 32768 && frameSize > 10 {
			lzxUnE8(chunk, int32(frame*lzxFrame), intelSize)
		}
		out = append(out, chunk...)
		// realign to 16 bits
		if blockType != 3 {
			if b.left > 0 {
				b.fill(16)
			}
			if r := b.left & 15; r != 0 {
				b.drop(r)
			}
		}
		// a match may have run past the frame: those bytes start the next one
		fpos = frameEnd
		if fpos == wsize {
			fpos, wpos = 0, wpos-wsize
		}
	}
	return out, nil
}

// lzxUnE8 undoes the Intel call translation: an absolute target the
// compressor wrote after each E8 byte goes back to a relative one.
func lzxUnE8(b []byte, pos, size int32) {
	for i := 0; i < len(b)-10; i++ {
		if b[i] != 0xE8 {
			continue
		}
		cur := pos + int32(i)
		abs := int32(binary.LittleEndian.Uint32(b[i+1:]))
		if abs >= -cur && abs < size {
			rel := abs - cur
			if abs < 0 {
				rel = abs + size
			}
			binary.LittleEndian.PutUint32(b[i+1:], uint32(rel))
		}
		i += 4
	}
}
