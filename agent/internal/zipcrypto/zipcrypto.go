// Package zipcrypto reads entries of encrypted zip files, which archive/zip
// does not decrypt: the legacy PKWARE scheme ("ZipCrypto") and WinZip AES
// (method 99), the two formats sample exchanges such as MalwareBazaar use
// (password "infected"). Entries are decrypted in memory; nothing is written
// to disk.
package zipcrypto

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// ErrAES: a method-99 entry without a usable WinZip AES extra field.
var ErrAES = errors.New("zip entry uses AES encryption without a valid AES header")

// ErrPassword: the password check byte or the CRC did not match.
var ErrPassword = errors.New("wrong password or corrupt entry")

type keys [3]uint32

func newKeys(password []byte) *keys {
	k := &keys{0x12345678, 0x23456789, 0x34567890}
	for _, b := range password {
		k.update(b)
	}
	return k
}

func (k *keys) update(b byte) {
	k[0] = crc32.IEEETable[byte(k[0])^b] ^ (k[0] >> 8)
	k[1] = (k[1]+(k[0]&0xff))*134775813 + 1
	k[2] = crc32.IEEETable[byte(k[2])^byte(k[1]>>24)] ^ (k[2] >> 8)
}

func (k *keys) decrypt(buf []byte) {
	for i, c := range buf {
		t := uint16(k[2] | 2)
		p := c ^ byte((t*(t^1))>>8)
		k.update(p)
		buf[i] = p
	}
}

// ReadFile returns the content of f, decrypting it with password when it is
// encrypted, and at most max bytes (larger entries are an error).
func ReadFile(f *zip.File, password []byte, max int64) ([]byte, error) {
	if int64(f.UncompressedSize64) > max {
		return nil, fmt.Errorf("%s: %d bytes, more than %d", f.Name, f.UncompressedSize64, max)
	}
	if f.Flags&0x1 == 0 { // not encrypted
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(io.LimitReader(r, max+1))
	}
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}
	enc, err := io.ReadAll(io.LimitReader(raw, int64(f.CompressedSize64)+1))
	if err != nil {
		return nil, err
	}
	method, checkCRC := f.Method, true
	var body []byte
	if f.Method == 99 {
		var a aesInfo
		if a, err = parseAES(f.Extra); err != nil {
			return nil, err
		}
		if body, err = decryptAES(enc, password, a); err != nil {
			return nil, err
		}
		method, checkCRC = a.method, a.version == 1 // AE-2 stores no CRC
	} else {
		if len(enc) < 12 {
			return nil, ErrPassword
		}
		k := newKeys(password)
		k.decrypt(enc)
		// the 12th header byte is the CRC's high byte, or the time's with a data descriptor
		check := byte(f.CRC32 >> 24)
		if f.Flags&0x8 != 0 {
			check = byte(f.ModifiedTime >> 8)
		}
		if enc[11] != check {
			return nil, ErrPassword
		}
		body = enc[12:]
	}
	var out []byte
	switch method {
	case zip.Store:
		out = body
	case zip.Deflate:
		fr := flate.NewReader(bytes.NewReader(body))
		out, err = io.ReadAll(io.LimitReader(fr, max+1))
		fr.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
	default:
		return nil, fmt.Errorf("%s: compression method %d not supported", f.Name, method)
	}
	if int64(len(out)) > max {
		return nil, fmt.Errorf("%s: more than %d bytes", f.Name, max)
	}
	if checkCRC && crc32.ChecksumIEEE(out) != f.CRC32 {
		return nil, ErrPassword
	}
	return out, nil
}

// aesInfo is the WinZip AES extra field (0x9901).
type aesInfo struct {
	version  uint16 // 1 = AE-1 (CRC kept), 2 = AE-2 (CRC zero)
	strength byte   // 1, 2, 3 = AES-128, -192, -256
	method   uint16 // the real compression method
}

func parseAES(extra []byte) (aesInfo, error) {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra)
		n := int(binary.LittleEndian.Uint16(extra[2:]))
		extra = extra[4:]
		if n > len(extra) {
			break
		}
		if id == 0x9901 && n >= 7 && extra[2] == 'A' && extra[3] == 'E' {
			a := aesInfo{binary.LittleEndian.Uint16(extra), extra[4], binary.LittleEndian.Uint16(extra[5:])}
			if a.strength < 1 || a.strength > 3 {
				break
			}
			return a, nil
		}
		extra = extra[n:]
	}
	return aesInfo{}, ErrAES
}

// decryptAES undoes WinZip AES: salt, 2-byte password verifier, AES-CTR
// data (little-endian counter from 1), 10-byte HMAC-SHA1 of the ciphertext.
func decryptAES(enc, password []byte, a aesInfo) ([]byte, error) {
	keyLen := 8 + 8*int(a.strength) // 16, 24, 32
	saltLen := keyLen / 2
	if len(enc) < saltLen+2+10 {
		return nil, ErrPassword
	}
	dk, err := pbkdf2.Key(sha1.New, string(password), enc[:saltLen], 1000, 2*keyLen+2)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(dk[2*keyLen:], enc[saltLen:saltLen+2]) {
		return nil, ErrPassword
	}
	data := enc[saltLen+2 : len(enc)-10]
	mac := hmac.New(sha1.New, dk[keyLen:2*keyLen])
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil)[:10], enc[len(enc)-10:]) {
		return nil, ErrPassword
	}
	block, err := aes.NewCipher(dk[:keyLen])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	var ctr, ks [aes.BlockSize]byte
	for off := 0; off < len(data); off += aes.BlockSize {
		for i := range ctr { // little-endian increment
			ctr[i]++
			if ctr[i] != 0 {
				break
			}
		}
		block.Encrypt(ks[:], ctr[:])
		end := min(off+aes.BlockSize, len(data))
		for i := off; i < end; i++ {
			out[i] = data[i] ^ ks[i-off]
		}
	}
	return out, nil
}
