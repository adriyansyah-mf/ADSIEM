package zipcrypto

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

// testdata/*.zip hold sample.txt (text, 72000 bytes) as Info-ZIP wrote it:
// `zip -P infected` (deflated), `zip -0 -P infected` (stored), `zip` (plain);
// aes256.zip (deflated) and aes128-store.zip (stored) are WinZip AES (AE-2)
// as pyzipper 0.4.0 wrote them, password infected.
const sampleSHA = "7ba32e4d4a5b440c6f8693b22d78e792ef0deed9ddb15d26238fcd6ac19872f1"

func entry(t *testing.T, name string) *zip.File {
	t.Helper()
	r, err := zip.OpenReader("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if len(r.File) != 1 {
		t.Fatalf("%s: %d entries", name, len(r.File))
	}
	return r.File[0]
}

func TestReadFile(t *testing.T) {
	for _, name := range []string{"deflate.zip", "store.zip", "plain.zip", "aes256.zip", "aes128-store.zip"} {
		b, err := ReadFile(entry(t, name), []byte("infected"), 1<<20)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != sampleSHA {
			t.Errorf("%s: sha256 %s", name, got)
		}
	}
}

func TestWrongPasswordAndLimit(t *testing.T) {
	if _, err := ReadFile(entry(t, "deflate.zip"), []byte("wrong"), 1<<20); !errors.Is(err, ErrPassword) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := ReadFile(entry(t, "store.zip"), []byte("infected"), 1000); err == nil {
		t.Error("an entry over the limit was read")
	}
	for _, name := range []string{"aes256.zip", "aes128-store.zip"} {
		if _, err := ReadFile(entry(t, name), []byte("wrong"), 1<<20); !errors.Is(err, ErrPassword) {
			t.Errorf("%s wrong password: %v", name, err)
		}
	}
}

// A flipped ciphertext byte fails the HMAC instead of yielding garbage.
func TestAESTamper(t *testing.T) {
	f := entry(t, "aes128-store.zip")
	raw, err := f.OpenRaw()
	if err != nil {
		t.Fatal(err)
	}
	enc := make([]byte, f.CompressedSize64)
	if _, err := io.ReadFull(raw, enc); err != nil {
		t.Fatal(err)
	}
	a, err := parseAES(f.Extra)
	if err != nil {
		t.Fatal(err)
	}
	enc[100] ^= 1
	if _, err := decryptAES(enc, []byte("infected"), a); !errors.Is(err, ErrPassword) {
		t.Errorf("tampered entry: %v", err)
	}
	if _, err := parseAES(nil); !errors.Is(err, ErrAES) {
		t.Errorf("no AES header: %v", err)
	}
}
