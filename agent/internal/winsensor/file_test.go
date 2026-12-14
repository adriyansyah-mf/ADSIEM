package winsensor

import (
	"strings"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/etw"
)

// Kernel-File events as etw.TestFileAndImageSources recorded them on the
// Windows runner: create, then rename (only the new name, the old one from
// the open of the same FileObject, in 8.3 form), then delete.
func kf(id uint16, pid uint32, props ...string) *etw.Event {
	ev := &etw.Event{ID: id, PID: pid, Provider: kernelFileProvider}
	for i := 0; i+1 < len(props); i += 2 {
		ev.Props = append(ev.Props, etw.Property{Name: props[i], Value: props[i+1]})
	}
	return ev
}

const vol = `\Device\HarddiskVolume3`

func newTestTracker() (*fileTracker, *time.Time) {
	j := newProcessJoiner(func(uint32) string { return `C:\Tools\locker.exe` },
		func(p string) string {
			if strings.HasPrefix(p, vol+`\`) {
				return "C:" + p[len(vol):]
			}
			return p
		})
	// The processes in these tests were seen starting; TestFileLineWaitsForItsProcess has one that was not.
	for _, pid := range []uint32{7, 6796} {
		j.remember(&process{pid: pid, image: `C:\Tools\locker.exe`})
	}
	now := time.Unix(1000, 0)
	tr := newFileTracker(j, 99, func(p string) string { return strings.Replace(p, `RUNNER~1`, `runneradmin`, 1) })
	tr.now = func() time.Time { return now }
	return tr, &now
}

func TestFileCreateRenameDelete(t *testing.T) {
	tr, _ := newTestTracker()
	if got := tr.file(kf(fileCreate, 7, "FileObject", "0xA", "FileName", vol+`\Users\RUNNER~1\doc.txt`)); got != nil {
		t.Fatalf("an open is only remembered: %v", got)
	}
	got := tr.file(kf(fileCreateNew, 7, "FileObject", "0xA", "CreateOptions", "0x3000060", "FileName", vol+`\Users\runneradmin\doc.txt`))
	want := `EventID=11 Channel="ETW" Provider="Microsoft-Windows-Kernel-File" ProcessId="7" Image="C:\Tools\locker.exe" ` +
		`FileAction="create" TargetFilename="C:\Users\runneradmin\doc.txt"`
	if len(got) != 1 || got[0].logType != LogTypeFile || got[0].line != want {
		t.Fatalf("create = %v\nwant %s", got, want)
	}
	tr.file(kf(fileCreate, 7, "FileObject", "0xB", "FileName", vol+`\Users\RUNNER~1\doc.txt`))
	got = tr.file(kf(fileRenamePath, 7, "FileObject", "0xB", "FilePath", vol+`\Users\runneradmin\doc.txt.locked`))
	if len(got) != 1 || !strings.Contains(got[0].line, `FileAction="rename" TargetFilename="C:\Users\runneradmin\doc.txt.locked" SourceFilename="C:\Users\runneradmin\doc.txt"`) ||
		!strings.HasPrefix(got[0].line, "EventID=11 ") {
		t.Fatalf("rename = %v", got)
	}
	got = tr.file(kf(fileDeletePath, 7, "FileObject", "0xC", "FilePath", vol+`\Users\runneradmin\doc.txt.locked`))
	if len(got) != 1 || !strings.HasPrefix(got[0].line, "EventID=23 ") || !strings.Contains(got[0].line, `FileAction="delete"`) {
		t.Fatalf("delete = %v", got)
	}
	// FILE_DELETE_ON_CLOSE open: a delete without DeletePath (8.3 dir expanded).
	got = tr.file(kf(fileCreate, 7, "FileObject", "0xD", "CreateOptions", "0x1001060", "FileName", vol+`\Users\RUNNER~1\old.txt`))
	if len(got) != 1 || !strings.HasPrefix(got[0].line, "EventID=23 ") || !strings.Contains(got[0].line, `TargetFilename="C:\Users\runneradmin\old.txt"`) {
		t.Fatalf("delete on close = %v", got)
	}
}

func TestFileSkips(t *testing.T) {
	tr, _ := newTestTracker()
	for name, ev := range map[string]*etw.Event{
		"directory":   kf(fileCreateNew, 7, "CreateOptions", "0x2200021", "FileName", vol+`\Temp\dir`),
		"agent":       kf(fileCreateNew, 99, "FileName", vol+`\ProgramData\SIEMAgent\journal.dat`),
		"named pipe":  kf(fileCreateNew, 7, "FileName", `\Device\NamedPipe\x`),
		"prefetch":    kf(fileCreateNew, 7, "FileName", vol+`\Windows\Prefetch\CMD.EXE-1.pf`),
		"no filename": kf(fileDeletePath, 7),
	} {
		if got := tr.file(ev); got != nil {
			t.Errorf("%s: reported %v", name, got)
		}
	}
}

func TestFileBudgetAndSummary(t *testing.T) {
	tr, now := newTestTracker()
	lines := 0
	for i := 0; i < fileBudget+15; i++ {
		lines += len(tr.file(kf(fileDeletePath, 7, "FilePath", vol+`\data\f`+string(rune('a'+i%26)))))
	}
	if lines != fileBudget {
		t.Fatalf("%d lines in a window, budget %d", lines, fileBudget)
	}
	if got := tr.tick(); got != nil {
		t.Fatalf("summary before the window ended: %v", got)
	}
	*now = now.Add(fileWindow)
	got := tr.tick()
	if len(got) != 1 || !strings.HasPrefix(got[0].line, "EventID=1100 ") || !strings.Contains(got[0].line, `Deletes="15"`) {
		t.Fatalf("summary = %v", got)
	}
}

func TestImageAndDriverLoads(t *testing.T) {
	tr, now := newTestTracker()
	dll := func(pid string, name string) *etw.Event {
		return &etw.Event{ID: imageLoadEvent, PID: 5, Props: []etw.Property{{Name: "ProcessID", Value: pid}, {Name: "ImageName", Value: name}}}
	}
	got := tr.image(dll("6796", vol+`\Users\a\evil.dll`))
	want := `EventID=7 Channel="ETW" Provider="Microsoft-Windows-Kernel-Process" ProcessId="6796" Image="C:\Tools\locker.exe" ImageLoaded="C:\Users\a\evil.dll"`
	if len(got) != 1 || got[0].logType != LogTypeImage || got[0].line != want {
		t.Fatalf("image load = %v\nwant %s", got, want)
	}
	if got := tr.image(dll("6796", vol+`\Users\a\EVIL.dll`)); got != nil {
		t.Fatalf("the same image/DLL pair is reported once a day: %v", got)
	}
	*now = now.Add(imageDedupe)
	if got := tr.image(dll("6796", vol+`\Users\a\evil.dll`)); len(got) != 1 {
		t.Fatalf("pair not reported again after a day: %v", got)
	}
	got = tr.image(dll("0", `\SystemRoot\System32\drivers\rootkit.sys`))
	if len(got) != 1 || got[0].line != `EventID=6 Channel="ETW" Provider="Microsoft-Windows-Kernel-Process" ImageLoaded="\SystemRoot\System32\drivers\rootkit.sys"` {
		t.Fatalf("driver load = %v", got)
	}
	if got := tr.image(dll("99", vol+`\Windows\System32\x.dll`)); got != nil {
		t.Fatalf("the agent's own loads are reported: %v", got)
	}
}

// OnDriver (the vulnerable driver check) gets each newly loaded driver once,
// as the line reports it; DLL loads never reach it.
func TestOnDriverSeesDriverLoads(t *testing.T) {
	tr, _ := newTestTracker()
	var seen []string
	tr.onDriver = func(path string) { seen = append(seen, path) }
	load := func(pid, name string) {
		tr.image(&etw.Event{ID: imageLoadEvent, PID: 5, Props: []etw.Property{{Name: "ProcessID", Value: pid}, {Name: "ImageName", Value: name}}})
	}
	load("4", vol+`\Temp\RTCore64.sys`)
	load("4", vol+`\Temp\RTCore64.sys`) // deduplicated like the line
	load("6796", vol+`\Users\a\evil.dll`)
	if len(seen) != 1 || seen[0] != `C:\Temp\RTCore64.sys` {
		t.Fatalf("onDriver saw %v", seen)
	}
}

// OnFile (the anti-ransomware feed) sees every event, past the line budget.
func TestOnFileSeesEveryEvent(t *testing.T) {
	tr, _ := newTestTracker()
	var seen []FileEvent
	tr.onFile = func(e FileEvent) { seen = append(seen, e) }
	tr.file(kf(fileCreate, 7, "FileObject", "0xE", "FileName", vol+`\data\a.txt`))
	tr.file(kf(fileRenamePath, 7, "FileObject", "0xE", "FilePath", vol+`\data\a.txt.locked`))
	for i := 0; i < fileBudget+10; i++ {
		tr.file(kf(fileDeletePath, 7, "FilePath", vol+`\data\x`))
	}
	if len(seen) != fileBudget+11 {
		t.Fatalf("OnFile saw %d events, want %d", len(seen), fileBudget+11)
	}
	r := seen[0]
	if r.Action != "rename" || r.PID != 7 || r.Image != `C:\Tools\locker.exe` ||
		r.Path != `C:\data\a.txt.locked` || r.From != `C:\data\a.txt` {
		t.Fatalf("rename event = %+v", r)
	}
}

// A short-lived child's file event often arrives before its process start
// (another session): the line waits for the start, or fileJoinWindow at most.
func TestFileLineWaitsForItsProcess(t *testing.T) {
	tr, now := newTestTracker()
	tr.j.fullImage = func(uint32) string { return "" } // gone by then
	if got := tr.file(kf(fileCreateNew, 55, "FileName", vol+`\data\a.txt`)); got != nil {
		t.Fatalf("sent before its process was seen: %v", got)
	}
	tr.j.remember(&process{pid: 55, image: `C:\Windows\System32\cmd.exe`, user: `WIN\bob`})
	got := tr.tick()
	if len(got) != 1 || !strings.Contains(got[0].line, `Image="C:\Windows\System32\cmd.exe" User="WIN\bob"`) {
		t.Fatalf("after the start = %v", got)
	}
	// A process never seen: sent without Image after fileJoinWindow.
	tr.file(kf(fileCreateNew, 56, "FileName", vol+`\data\b.txt`))
	if got := tr.tick(); got != nil {
		t.Fatalf("sent early: %v", got)
	}
	*now = now.Add(joinWindow)
	if got := tr.tick(); got != nil {
		t.Fatalf("sent after joinWindow, before fileJoinWindow: %v", got)
	}
	*now = now.Add(fileJoinWindow - joinWindow)
	got = tr.tick()
	if len(got) != 1 || strings.Contains(got[0].line, ` Image=`) || !strings.Contains(got[0].line, `b.txt`) {
		t.Fatalf("after fileJoinWindow = %v", got)
	}
	// Only the kernel half (a bare name) seen: still waiting for the full path.
	tr.file(kf(fileCreateNew, 58, "FileName", vol+`\data\c.txt`))
	tr.j.pending[58] = &process{pid: 58, image: "cmd.exe", haveKernel: true}
	if got := tr.tick(); got != nil {
		t.Fatalf("sent with a bare image name: %v", got)
	}
	tr.j.pending[58].image = `C:\Windows\System32\cmd.exe`
	if got := tr.tick(); len(got) != 1 || !strings.Contains(got[0].line, `Image="C:\Windows\System32\cmd.exe"`) {
		t.Fatalf("after the provider half = %v", got)
	}
	delete(tr.j.pending, 58)
	// Image loads dedupe on the resolved image.
	dll := &etw.Event{ID: imageLoadEvent, Props: []etw.Property{{Name: "ProcessID", Value: "57"}, {Name: "ImageName", Value: vol + `\x.dll`}}}
	tr.image(dll)
	tr.j.remember(&process{pid: 57, image: `C:\A\a.exe`})
	if got := tr.tick(); len(got) != 1 || !strings.Contains(got[0].line, `Image="C:\A\a.exe"`) {
		t.Fatalf("deferred image load = %v", got)
	}
	if got := tr.flushAll(); got != nil {
		t.Fatalf("nothing should be left: %v", got)
	}
}

func TestCredentialStoreOpens(t *testing.T) {
	tr, _ := newTestTracker()
	tr.j.remember(&process{pid: 30, ppid: 7, image: `C:\Program Files\nodejs\node.exe`, user: `CORP\alice`})
	tr.j.remember(&process{pid: 31, image: `C:\Program Files\Google\Chrome\Application\chrome.exe`})
	login := vol + `\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data`
	got := tr.file(kf(fileCreate, 30, "FileObject", "0x1", "FileName", login))
	want := `event=credential_access store=browser_passwords target="C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data" image="C:\\Program Files\\nodejs\\node.exe" pid=30 ppid=7 user="CORP\\alice"`
	if len(got) != 1 || got[0].logType != "credential_access" || got[0].line != want {
		t.Fatalf("node opening Login Data = %v\nwant %s", got, want)
	}
	// the same process and kind again: once per window
	if got := tr.file(kf(fileCreate, 30, "FileObject", "0x2", "FileName", login)); got != nil {
		t.Fatalf("repeat = %v", got)
	}
	// Chrome opening its own profile: nothing
	if got := tr.file(kf(fileCreate, 31, "FileObject", "0x3", "FileName", login)); got != nil {
		t.Fatalf("chrome = %v", got)
	}
	// an ordinary file: nothing
	if got := tr.file(kf(fileCreate, 30, "FileObject", "0x4", "FileName", vol+`\Users\alice\project\index.js`)); got != nil {
		t.Fatalf("project file = %v", got)
	}
	// the agent itself: nothing
	if got := tr.file(kf(fileCreate, 99, "FileObject", "0x5", "FileName", vol+`\Users\alice\.ssh\id_rsa`)); got != nil {
		t.Fatalf("agent = %v", got)
	}
}
