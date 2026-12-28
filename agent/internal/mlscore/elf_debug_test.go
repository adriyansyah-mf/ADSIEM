package mlscore

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"math/rand"
	"slices"
	"testing"
)

type elfSection struct {
	name  string
	flags elf.SectionFlag
	data  []byte
}

// buildELF writes a minimal ELF64 file with these sections (no program
// headers), enough for debug/elf and ScoreELF.
func buildELF(t *testing.T, secs []elfSection) []byte {
	t.Helper()
	shstr := []byte{0}
	nameOff := make([]uint32, len(secs)+1)
	for i, s := range secs {
		nameOff[i] = uint32(len(shstr))
		shstr = append(append(shstr, s.name...), 0)
	}
	nameOff[len(secs)] = uint32(len(shstr))
	shstr = append(append(shstr, ".shstrtab"...), 0)

	var body bytes.Buffer
	offs := make([]uint64, len(secs)+1)
	at := uint64(64)
	for i, s := range secs {
		offs[i] = at
		body.Write(s.data)
		at += uint64(len(s.data))
	}
	offs[len(secs)] = at
	body.Write(shstr)
	at += uint64(len(shstr))
	shoff := (at + 7) &^ 7
	body.Write(make([]byte, shoff-at))

	le := binary.LittleEndian
	var out bytes.Buffer
	ident := [16]byte{0x7f, 'E', 'L', 'F', 2, 1, 1}
	out.Write(ident[:])
	binary.Write(&out, le, uint16(elf.ET_DYN))
	binary.Write(&out, le, uint16(elf.EM_X86_64))
	binary.Write(&out, le, uint32(1))
	binary.Write(&out, le, uint64(0)) // entry
	binary.Write(&out, le, uint64(0)) // phoff
	binary.Write(&out, le, shoff)
	binary.Write(&out, le, uint32(0))           // flags
	binary.Write(&out, le, uint16(64))          // ehsize
	binary.Write(&out, le, uint16(56))          // phentsize
	binary.Write(&out, le, uint16(0))           // phnum
	binary.Write(&out, le, uint16(64))          // shentsize
	binary.Write(&out, le, uint16(len(secs)+2)) // shnum: null + secs + shstrtab
	binary.Write(&out, le, uint16(len(secs)+1)) // shstrndx
	out.Write(body.Bytes())
	sh := func(name uint32, typ elf.SectionType, flags elf.SectionFlag, off, size uint64) {
		binary.Write(&out, le, name)
		binary.Write(&out, le, uint32(typ))
		binary.Write(&out, le, uint64(flags))
		binary.Write(&out, le, uint64(0)) // addr
		binary.Write(&out, le, off)
		binary.Write(&out, le, size)
		binary.Write(&out, le, uint32(0)) // link
		binary.Write(&out, le, uint32(0)) // info
		binary.Write(&out, le, uint64(1)) // addralign
		binary.Write(&out, le, uint64(0)) // entsize
	}
	sh(0, elf.SHT_NULL, 0, 0, 0)
	for i, s := range secs {
		sh(nameOff[i], elf.SHT_PROGBITS, s.flags, offs[i], uint64(len(s.data)))
	}
	sh(nameOff[len(secs)], elf.SHT_STRTAB, 0, offs[len(secs)], uint64(len(shstr)))
	b := out.Bytes()
	if _, err := elf.NewFile(bytes.NewReader(b)); err != nil {
		t.Fatalf("test ELF does not parse: %v", err)
	}
	return b
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(b)
	return b
}

// RHEL, Fedora and their rebuilds ship every binary with MiniDebugInfo: an
// xz-compressed symbol table in .gnu_debugdata, high entropy by design.
// With the /dev/tcp/ string bash itself carries, a stock RHEL bash scored
// 0.45 (suspicious) on Zimbra's mail server (2026-12-28).
func TestCompressedDebugInfoIsNotPackedContent(t *testing.T) {
	code := bytes.Repeat([]byte("\x55\x48\x89\xe5\x48\x83\xec\x10\xc9\xc3"), 1000)
	for name, flags := range map[string]elf.SectionFlag{
		".gnu_debugdata": 0, ".debug_info": 0, ".zdebug_info": 0, ".debug_line": elf.SHF_COMPRESSED,
	} {
		b := buildELF(t, []elfSection{{".text", elf.SHF_ALLOC | elf.SHF_EXECINSTR, code}, {name, flags, random(20000)},
			{".rodata", elf.SHF_ALLOC, []byte("/dev/tcp/%s/%d")}})
		_, reasons, ok := ScoreELF(b)
		if !ok || slices.Contains(reasons, "section with packed / encrypted content") {
			t.Errorf("%s: reasons %v", name, reasons)
		}
	}
	// packed code in a section the program loads is still packed
	b := buildELF(t, []elfSection{{".text", elf.SHF_ALLOC | elf.SHF_EXECINSTR, random(20000)}})
	if _, reasons, _ := ScoreELF(b); !slices.Contains(reasons, "section with packed / encrypted content") {
		t.Errorf("packed .text: reasons %v", reasons)
	}
	// and a non-debug section the loader skips, holding an encrypted payload
	b = buildELF(t, []elfSection{{".text", elf.SHF_ALLOC | elf.SHF_EXECINSTR, code}, {".payload", 0, random(20000)}})
	if _, reasons, _ := ScoreELF(b); !slices.Contains(reasons, "section with packed / encrypted content") {
		t.Errorf("payload section: reasons %v", reasons)
	}
}
