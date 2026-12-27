package authenticode

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// excluding returns b without the given [start, end) ranges (sorted).
func excluding(b []byte, ranges ...[2]int) []byte {
	var out []byte
	at := 0
	for _, r := range ranges {
		out = append(out, b[at:r[0]]...)
		at = r[1]
	}
	return append(out, b[at:]...)
}

func TestDigestSkipsChecksumAndSignature(t *testing.T) {
	for _, plus := range []bool{false, true} {
		ca, leaf := certs(t, "X", "X")
		b := pe(signedData(leaf, ca, leaf), plus)
		opt := 64 + 24
		dirs := 96
		if plus {
			dirs = 112
		}
		chk, sec := opt+64, opt+dirs+32
		certOff := 64 + 24 + 224
		if plus {
			certOff = 64 + 24 + 240
		}
		want := excluding(b, [2]int{chk, chk + 4}, [2]int{sec, sec + 8}, [2]int{certOff, len(b)})
		h, err := Digest(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		s1, s256 := sha1.Sum(want), sha256.Sum256(want)
		if h.SHA1 != strings.ToUpper(hex.EncodeToString(s1[:])) || h.SHA256 != strings.ToUpper(hex.EncodeToString(s256[:])) {
			t.Fatalf("plus=%v: %+v", plus, h)
		}
		// the checksum and the signature do not change the digest
		b2 := append([]byte(nil), b[:certOff]...)
		b2[chk] ^= 0xFF
		h2, _ := Digest(bytes.NewReader(b2), int64(len(b2)))
		b3 := append([]byte(nil), b2...)
		b3[sec], b3[sec+1], b3[sec+2], b3[sec+3] = 0, 0, 0, 0
		b3[sec+4], b3[sec+5], b3[sec+6], b3[sec+7] = 0, 0, 0, 0
		h3, _ := Digest(bytes.NewReader(b3), int64(len(b3)))
		if h2 != h3 || h3 != h {
			t.Fatalf("plus=%v: signed %v, unsigned %v %v", plus, h, h2, h3)
		}
	}
}

func TestDigestOfUnsignedFileCoversTheRest(t *testing.T) {
	b := append(pe(nil, false), []byte("section data and overlay")...)
	chk, sec := 64+24+64, 64+24+96+32
	want := excluding(b, [2]int{chk, chk + 4}, [2]int{sec, sec + 8})
	h, err := Digest(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(want)
	if h.SHA256 != strings.ToUpper(hex.EncodeToString(s[:])) {
		t.Fatalf("%+v", h)
	}
}

func TestDigestOfNotPE(t *testing.T) {
	b := []byte("\x7fELF not a windows program at all, just padding to sixty-four bytes")
	if _, err := Digest(bytes.NewReader(b), int64(len(b))); !errors.Is(err, errNotPE) {
		t.Fatalf("err = %v", err)
	}
	if _, err := DigestFile(filepath.Join(t.TempDir(), "missing.exe")); err == nil {
		t.Fatal("missing file")
	}
}

// embeddedDigest reads the Authenticode digest a signed file carries
// (SpcIndirectDataContent.messageDigest) and its algorithm OID.
func embeddedDigest(t *testing.T, path string) (asn1.ObjectIdentifier, []byte) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	st, _ := f.Stat()
	off, n, err := securityDirectory(f, st.Size())
	if err != nil {
		return nil, nil
	}
	blob := make([]byte, n)
	f.ReadAt(blob, off)
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(blob[8:], &ci); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var sd asn1.RawValue
	asn1.Unmarshal(ci.Content.Bytes, &sd)
	fields, _ := children(sd.Bytes)
	// version, digestAlgorithms, contentInfo{type, [0] SpcIndirectDataContent}
	var inner struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(fields[2].FullBytes, &inner); err != nil {
		t.Fatalf("%s: content info: %v", path, err)
	}
	var spc struct {
		Data   asn1.RawValue
		Digest struct {
			Alg struct {
				OID    asn1.ObjectIdentifier
				Params asn1.RawValue `asn1:"optional"`
			}
			Sum []byte
		}
	}
	if _, err := asn1.Unmarshal(inner.Content.Bytes, &spc); err != nil {
		t.Fatalf("%s: indirect data: %v", path, err)
	}
	return spc.Digest.Alg.OID, spc.Digest.Sum
}

// TestDigestMatchesRealSignatures compares the digest with the one a vendor
// signed into a real program, for whichever signed programs this host has.
func TestDigestMatchesRealSignatures(t *testing.T) {
	var candidates []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		root := os.Getenv(env)
		if root == "" {
			continue
		}
		m, _ := filepath.Glob(filepath.Join(root, "*", "*.exe"))
		candidates = append(candidates, m...)
		m, _ = filepath.Glob(filepath.Join(root, "*", "*", "*.exe"))
		candidates = append(candidates, m...)
	}
	sha1OID := asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	sha256OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	checked := 0
	for _, p := range candidates {
		oid, sum := embeddedDigest(t, p)
		if sum == nil {
			continue
		}
		h, err := DigestFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		got := ""
		switch {
		case oid.Equal(sha256OID):
			got = h.SHA256
		case oid.Equal(sha1OID):
			got = h.SHA1
		default:
			continue
		}
		if want := strings.ToUpper(hex.EncodeToString(sum)); got != want {
			t.Errorf("%s: digest %s, signed %s", p, got, want)
		}
		if checked++; checked >= 25 {
			break
		}
	}
	if checked == 0 {
		t.Skip("no signed programs found on this host")
	}
	t.Logf("%d signed programs match", checked)
}
