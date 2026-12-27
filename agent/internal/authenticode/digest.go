package authenticode

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

// Hashes are a PE file's Authenticode digests, upper-case hex: what a WDAC
// hash rule (Hash="...") and a signature's SpcIndirectDataContent hold.
type Hashes struct {
	SHA1   string
	SHA256 string
}

// DigestFile returns the Authenticode digests of the PE file at path.
func DigestFile(path string) (Hashes, error) {
	f, err := os.Open(path)
	if err != nil {
		return Hashes{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Hashes{}, err
	}
	return Digest(f, st.Size())
}

// Digest returns the Authenticode digests of the PE file in r: the file
// without its checksum, its security directory entry and the attribute
// certificate table, so signing a file does not change it. The bytes are
// hashed in file order, which is the specification's section order for
// every linker-produced file.
func Digest(r io.ReaderAt, size int64) (Hashes, error) {
	var dos [64]byte
	if size < 64 {
		return Hashes{}, errNotPE
	}
	if _, err := r.ReadAt(dos[:], 0); err != nil || dos[0] != 'M' || dos[1] != 'Z' {
		return Hashes{}, errNotPE
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[0x3C:]))
	if peOff <= 0 || peOff > size-24 {
		return Hashes{}, errNotPE
	}
	var hdr [24]byte
	if _, err := r.ReadAt(hdr[:], peOff); err != nil || !bytes.Equal(hdr[:4], []byte("PE\x00\x00")) {
		return Hashes{}, errNotPE
	}
	optSize := int64(binary.LittleEndian.Uint16(hdr[20:22]))
	opt := peOff + 24
	var magic [2]byte
	if _, err := r.ReadAt(magic[:], opt); err != nil {
		return Hashes{}, errNotPE
	}
	var dirs int64
	switch binary.LittleEndian.Uint16(magic[:]) {
	case 0x10b:
		dirs = 96
	case 0x20b:
		dirs = 112
	default:
		return Hashes{}, errNotPE
	}
	checksum := opt + 64
	if checksum+4 > size || 68 > optSize {
		return Hashes{}, errNotPE
	}
	// [start, end) ranges left out
	skip := [][2]int64{{checksum, checksum + 4}}
	if entry := opt + dirs + 4*8; dirs+5*8 <= optSize && entry+8 <= size {
		skip = append(skip, [2]int64{entry, entry + 8})
		var dd [8]byte
		if _, err := r.ReadAt(dd[:], entry); err == nil {
			off := int64(binary.LittleEndian.Uint32(dd[0:4]))
			n := int64(binary.LittleEndian.Uint32(dd[4:8]))
			if off > entry+8 && n > 0 && off+n <= size {
				skip = append(skip, [2]int64{off, off + n})
			}
		}
	}
	h1, h256 := sha1.New(), sha256.New()
	w := io.MultiWriter(h1, h256)
	at := int64(0)
	for _, s := range skip {
		if err := copyRange(w, r, at, s[0]); err != nil {
			return Hashes{}, err
		}
		at = s[1]
	}
	if err := copyRange(w, r, at, size); err != nil {
		return Hashes{}, err
	}
	return Hashes{SHA1: hexSum(h1), SHA256: hexSum(h256)}, nil
}

func copyRange(w io.Writer, r io.ReaderAt, from, to int64) error {
	if to <= from {
		return nil
	}
	if _, err := io.Copy(w, io.NewSectionReader(r, from, to-from)); err != nil {
		return fmt.Errorf("authenticode: read: %w", err)
	}
	return nil
}

func hexSum(h hash.Hash) string { return strings.ToUpper(hex.EncodeToString(h.Sum(nil))) }
