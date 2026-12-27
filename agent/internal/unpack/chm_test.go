package unpack

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func encintOf(v uint64) []byte {
	var out []byte
	out = append(out, byte(v&0x7f))
	for v >>= 7; v > 0; v >>= 7 {
		out = append([]byte{byte(v&0x7f) | 0x80}, out...)
	}
	return out
}

// chmStored builds an ITSF v3 file whose files are all in section 0.
func chmStored(files map[string][]byte, order []string) []byte {
	const chunk = 0x1000
	var content []byte
	var entries []byte
	for _, name := range order {
		d := files[name]
		entries = append(entries, encintOf(uint64(len(name)))...)
		entries = append(entries, name...)
		entries = append(entries, encintOf(0)...)
		entries = append(entries, encintOf(uint64(len(content)))...)
		entries = append(entries, encintOf(uint64(len(d)))...)
		content = append(content, d...)
	}
	pmgl := make([]byte, chunk)
	copy(pmgl, "PMGL")
	copy(pmgl[0x14:], entries)
	binary.LittleEndian.PutUint32(pmgl[4:], uint32(chunk-0x14-len(entries)))
	itsp := make([]byte, 0x54)
	copy(itsp, "ITSP")
	binary.LittleEndian.PutUint32(itsp[4:], 1)
	binary.LittleEndian.PutUint32(itsp[8:], 0x54)
	binary.LittleEndian.PutUint32(itsp[0x10:], chunk)
	binary.LittleEndian.PutUint32(itsp[0x2C:], 1)
	dir := append(itsp, pmgl...)
	hdr := make([]byte, 0x60)
	copy(hdr, "ITSF")
	binary.LittleEndian.PutUint32(hdr[4:], 3)
	binary.LittleEndian.PutUint32(hdr[8:], 0x60)
	binary.LittleEndian.PutUint64(hdr[0x48:], 0x60)
	binary.LittleEndian.PutUint64(hdr[0x50:], uint64(len(dir)))
	binary.LittleEndian.PutUint64(hdr[0x58:], uint64(0x60+len(dir)))
	return append(append(hdr, dir...), content...)
}

func TestCHMStoredFiles(t *testing.T) {
	files := map[string][]byte{
		"/index.htm":      []byte(`<html><object classid="clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11"><param name="Item1" value=",cmd.exe,/c calc"></object></html>`),
		"/res/update.exe": minimalPE(0x400),
		"/#SYSTEM":        []byte("internal"),
		"::DataSpace/NameList": []byte("internal"),
	}
	b := chmStored(files, []string{"/index.htm", "/res/update.exe", "/#SYSTEM", "::DataSpace/NameList"})
	if Kind(b) != "chm" {
		t.Fatalf("kind %q", Kind(b))
	}
	r := Open(b, DefaultLimits)
	got := map[string][]byte{}
	for _, it := range r.Items {
		got[it.Path] = it.Data
	}
	if len(got) != 2 || !bytes.Equal(got["index.htm"], files["/index.htm"]) || !bytes.Equal(got["res/update.exe"], files["/res/update.exe"]) {
		t.Fatalf("items %v notes %v", paths(r), r.Notes)
	}
}

func TestCHMDamagedNeverPanics(t *testing.T) {
	b := chmStored(map[string][]byte{"/a.htm": []byte("<html>x</html>")}, []string{"/a.htm"})
	for i := 0; i < len(b); i += 3 {
		m := append([]byte(nil), b...)
		m[i] ^= 0xFF
		Open(m, DefaultLimits)
		Open(m[:i], DefaultLimits)
	}
}

// A real compiled help file (LZX section with resets), where one exists on
// this host: WinRAR ships one.
func TestCHMRealFile(t *testing.T) {
	p := `C:\Program Files\WinRAR\WinRAR.chm`
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skip("no CHM on this host")
	}
	r := Open(b, DefaultLimits)
	html := 0
	for _, it := range r.Items {
		if strings.HasSuffix(strings.ToLower(it.Path), ".htm") || strings.HasSuffix(strings.ToLower(it.Path), ".html") {
			if !bytes.Contains(bytes.ToLower(it.Data[:min(len(it.Data), 512)]), []byte("<")) {
				t.Fatalf("%s does not look like HTML: %q", it.Path, it.Data[:min(len(it.Data), 64)])
			}
			html++
		}
	}
	if html < 10 {
		t.Fatalf("%d HTML pages; notes %v", html, r.Notes)
	}
	t.Logf("%d items, %d HTML pages, notes %v", len(r.Items), html, r.Notes)
}
