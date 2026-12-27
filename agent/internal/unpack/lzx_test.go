package unpack

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// Cabinets made by Windows' makecab with LZX (testdata, see lzx.go):
// payload_lzx21.cab holds 240777 bytes of text, x86-like code with E8 calls
// (Intel translation) and random bytes (uncompressed blocks), window 2^21;
// small_lzx15.cab one short text file, window 2^15.
func TestCabLZX(t *testing.T) {
	for _, c := range []struct {
		file, name, sha string
		size            int
	}{
		{"testdata/payload_lzx21.cab", "payload.bin", "2f66665658280d4e7e00ce3460e8e3e22e326e92bb340a8e8bda042d98599d26", 240777},
		{"testdata/small_lzx15.cab", "small.txt", "b157b5ff6a7087e626e11799bf92ed1c70df7af7f09ac3da6a36e079e96faef5", 27},
	} {
		b, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		r := Open(b, DefaultLimits)
		var got []byte
		for _, it := range r.Items {
			if it.Path == c.name {
				got = it.Data
			}
		}
		sum := sha256.Sum256(got)
		if len(got) != c.size || hex.EncodeToString(sum[:]) != c.sha {
			t.Fatalf("%s: %d bytes, sha %x (notes %v)", c.file, len(got), sum, r.Notes)
		}
	}
}

func TestLZXRejectsGarbage(t *testing.T) {
	junk := make([]byte, 4000)
	for i := range junk {
		junk[i] = byte(i * 7)
	}
	if _, err := lzxDecode(junk, 16, 32768); err == nil {
		t.Log("garbage decoded without error (allowed, but must not panic)")
	}
	if _, err := lzxDecode(nil, 16, 100); err == nil {
		t.Fatal("empty input must fail")
	}
}

// Damaged LZX data (bytes flipped, cut short) must fail or decode, never
// panic: cabinets come from attackers.
func TestLZXDamagedNeverPanics(t *testing.T) {
	b, err := os.ReadFile("testdata/payload_lzx21.cab")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1500; i++ {
		m := append([]byte(nil), b...)
		for k := 0; k < 1+i%5; k++ {
			p := 100 + (i*7919+k*104729)%(len(m)-100)
			m[p] ^= byte(1 + (i+k)%255)
		}
		if i%10 == 0 {
			m = m[:len(m)/2+i]
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("mutation %d: panic %v", i, r)
				}
			}()
			Open(m, DefaultLimits)
		}()
	}
}
