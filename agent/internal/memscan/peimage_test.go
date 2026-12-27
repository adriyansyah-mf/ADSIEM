package memscan

import (
	"encoding/binary"
	"testing"
)

// tinyPE is a PE32 with one executable section (.text at RVA 0x1000, file
// offset 0x200), one export ("Fn" at 0x1010), and one HIGHLOW relocation at
// RVA 0x1004 holding ImageBase+0x1100.
func tinyPE(t *testing.T) []byte {
	b := make([]byte, 0x600)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3C:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	coff := 0x44
	binary.LittleEndian.PutUint16(b[coff:], 0x14c)
	binary.LittleEndian.PutUint16(b[coff+2:], 3) // sections
	binary.LittleEndian.PutUint32(b[coff+4:], 0x5EED)
	binary.LittleEndian.PutUint16(b[coff+16:], 224)
	opt := coff + 20
	binary.LittleEndian.PutUint16(b[opt:], 0x10b)
	binary.LittleEndian.PutUint32(b[opt+28:], 0x10000000) // ImageBase
	binary.LittleEndian.PutUint32(b[opt+32:], 0x1000)     // SectionAlignment
	binary.LittleEndian.PutUint32(b[opt+36:], 0x200)      // FileAlignment
	binary.LittleEndian.PutUint32(b[opt+56:], 0x4000)     // SizeOfImage
	binary.LittleEndian.PutUint32(b[opt+60:], 0x200)      // SizeOfHeaders
	binary.LittleEndian.PutUint32(b[opt+92:], 16)         // NumberOfRvaAndSizes
	dd := opt + 96
	binary.LittleEndian.PutUint32(b[dd:], 0x2000)     // export dir RVA
	binary.LittleEndian.PutUint32(b[dd+4:], 0x100)    //   size
	binary.LittleEndian.PutUint32(b[dd+5*8:], 0x3000) // reloc dir RVA
	binary.LittleEndian.PutUint32(b[dd+5*8+4:], 12)   //   size
	sec := opt + 224
	add := func(i int, name string, va, raw uint32, chars uint32) {
		s := sec + i*40
		copy(b[s:], name)
		binary.LittleEndian.PutUint32(b[s+8:], 0x200)
		binary.LittleEndian.PutUint32(b[s+12:], va)
		binary.LittleEndian.PutUint32(b[s+16:], 0x200)
		binary.LittleEndian.PutUint32(b[s+20:], raw)
		binary.LittleEndian.PutUint32(b[s+36:], chars)
	}
	add(0, ".text", 0x1000, 0x200, 0x60000020)
	add(1, ".rdata", 0x2000, 0x400, 0x40000040)
	add(2, ".reloc", 0x3000, 0x400+0x100, 0x42000040) // shares the file tail
	// .text: bytes 0..15 pattern, a relocated pointer at +4, Fn at +0x10
	for i := 0; i < 0x200; i++ {
		b[0x200+i] = byte(i)
	}
	binary.LittleEndian.PutUint32(b[0x204:], 0x10001100)
	copy(b[0x210:], []byte{0x8B, 0xFF, 0x55, 0x8B, 0xEC})
	// export directory at RVA 0x2000 (file 0x400)
	e := 0x400
	binary.LittleEndian.PutUint32(b[e+20:], 1)      // NumberOfFunctions
	binary.LittleEndian.PutUint32(b[e+24:], 1)      // NumberOfNames
	binary.LittleEndian.PutUint32(b[e+28:], 0x2040) // AddressOfFunctions
	binary.LittleEndian.PutUint32(b[e+32:], 0x2050) // AddressOfNames
	binary.LittleEndian.PutUint32(b[e+36:], 0x2060) // AddressOfNameOrdinals
	binary.LittleEndian.PutUint32(b[e+0x40:], 0x1010)
	binary.LittleEndian.PutUint32(b[e+0x50:], 0x2070)
	binary.LittleEndian.PutUint16(b[e+0x60:], 0)
	copy(b[e+0x70:], "Fn\x00")
	// relocation block at RVA 0x3000 (file 0x500): page 0x1000, one HIGHLOW at +4, one pad
	r := 0x500
	binary.LittleEndian.PutUint32(b[r:], 0x1000)
	binary.LittleEndian.PutUint32(b[r+4:], 12)
	binary.LittleEndian.PutUint16(b[r+8:], 3<<12|0x004)
	binary.LittleEndian.PutUint16(b[r+10:], 0)
	return b
}

func TestParseImageAndRelocate(t *testing.T) {
	img, err := parseImage(tinyPE(t))
	if err != nil {
		t.Fatal(err)
	}
	if img.is64 || img.imageBase != 0x10000000 || img.timeDateStamp != 0x5EED || img.sizeOfImage != 0x4000 {
		t.Fatalf("%+v", img)
	}
	if rva, ok := img.exports["Fn"]; !ok || rva != 0x1010 {
		t.Fatalf("exports %v", img.exports)
	}
	text := img.execSections()
	if len(text) != 1 || text[0].va != 0x1000 {
		t.Fatalf("sections %+v", text)
	}
	// loaded at its preferred base: the file bytes as they are
	b := img.bytesAt(0x1000, 16, 0x10000000)
	if binary.LittleEndian.Uint32(b[4:]) != 0x10001100 || b[0] != 0 || b[15] != 15 {
		t.Fatalf("% x", b)
	}
	// loaded elsewhere: the relocated slot moves with it, nothing else does
	b = img.bytesAt(0x1000, 16, 0x20000000)
	if binary.LittleEndian.Uint32(b[4:]) != 0x20001100 || b[3] != 3 || b[8] != 8 {
		t.Fatalf("% x", b)
	}
	// a slot cut by the window's start or end is still adjusted byte-wise
	b = img.bytesAt(0x1006, 4, 0x20000000)
	full := img.bytesAt(0x1000, 16, 0x20000000)
	if string(b) != string(full[6:10]) {
		t.Fatalf("partial % x vs % x", b, full[6:10])
	}
	if f := img.bytesAt(0x1010, 5, 0x20000000); f[0] != 0x8B || f[4] != 0xEC {
		t.Fatalf("fn % x", f)
	}
}

func TestParseImageRejectsJunk(t *testing.T) {
	if _, err := parseImage([]byte("MZ not really")); err == nil {
		t.Fatal("junk parsed")
	}
}

func TestLongestDiffRun(t *testing.T) {
	a := make([]byte, 2000)
	b := make([]byte, 2000)
	copy(b[10:], []byte{1, 2, 3, 4, 5})   // a hook: 5 bytes
	for i := 700; i < 1300; i++ { // shellcode: 600 bytes
		b[i] = 0xCC
	}
	run, total := diffRun(a, b)
	if run != 600 || total != 605 {
		t.Fatalf("run %d total %d", run, total)
	}
}

// The header page comes from another process's memory, which that process
// can write: a PE signature near the end of the page must not crash the agent.
func TestParseImageTruncatedOptionalHeader(t *testing.T) {
	b := make([]byte, 4096)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3C:], 4070)
	copy(b[4070:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[4094:], 0x20b)
	if _, err := parseImage(b); err == nil {
		t.Fatal("a cut optional header is not a usable image")
	}
}

func TestParseImageSurvivesMutatedHeaders(t *testing.T) {
	orig := tinyPE(t)
	seed := uint32(1)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed }
	for i := 0; i < 20000; i++ {
		b := append([]byte(nil), orig...)
		for k := 0; k < 1+int(next()%4); k++ {
			b[int(next())%min(len(b), 1024)] = byte(next())
		}
		if n := int(next()) % len(b); n > 0x40 && i%3 == 0 {
			b = b[:n]
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("case %d: panic %v", i, r)
				}
			}()
			parseImage(b)
		}()
	}
}
