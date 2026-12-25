package winsensor

import (
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/etw"
)

// A signed program copied into Downloads next to an unsigned DLL: the load
// line carries both signatures and SameDirectory. System DLLs are not
// verified at all.
func TestImageLoadSideloadFields(t *testing.T) {
	j := newProcessJoiner(func(uint32) string { return "" }, func(p string) string {
		if strings.HasPrefix(p, vol+`\`) {
			return "C:" + p[len(vol):]
		}
		return p
	})
	host := `C:\Users\a\Downloads\Update\Teams.exe`
	j.remember(&process{pid: 300, image: host, user: `CORP\a`})
	tr, _ := newTestTracker()
	tr.j = j
	var asked []string
	tr.signer = func(p string) (string, string) {
		asked = append(asked, p)
		if p == host {
			return "verified", "Microsoft Corporation"
		}
		return "unsigned", ""
	}
	load := func(name string) []out {
		return tr.image(&etw.Event{ID: imageLoadEvent, PID: 5, Props: []etw.Property{
			{Name: "ProcessID", Value: "300"}, {Name: "ImageName", Value: name}}})
	}
	got := load(vol + `\Users\a\Downloads\Update\version.dll`)
	if len(got) != 1 {
		t.Fatalf("lines %v", got)
	}
	for _, want := range []string{`Signed="false"`, `SignatureStatus="Unavailable"`, `ImageSignatureStatus="Valid"`, `SameDirectory="true"`} {
		if !strings.Contains(got[0].line, want) {
			t.Fatalf("line %s\nwant ...%s...", got[0].line, want)
		}
	}
	asked = nil
	got = load(vol + `\Windows\System32\kernel32.dll`)
	if len(got) != 1 || strings.Contains(got[0].line, "Signed=") || len(asked) != 0 {
		t.Fatalf("system DLL: %v (verified %v)", got, asked)
	}
	if !outsideSystem(`C:\Windows\Temp\x.dll`) || outsideSystem(`C:\Program Files (x86)\App\a.dll`) || outsideSystem(`\\server\share\a.dll`) {
		t.Fatal("outsideSystem")
	}
}
