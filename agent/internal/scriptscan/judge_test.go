package scriptscan

import (
	"context"
	"strings"
	"testing"
)

func TestJudgeBlocksBeforeTheScriptRuns(t *testing.T) {
	var o out
	action := "block"
	var killed []uint32
	excluded := ""
	s := &Scanner{Yara: builtinYara(t), Push: o.push, Action: func() string { return action },
		Kill:     func(pid uint32) error { killed = append(killed, pid); return nil },
		Excluded: func(image, name, sha string) bool { return image == excluded }, Self: 1}
	ctx := context.Background()
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

	if !s.Judge(ctx, Script{PID: 200, Image: ps, App: "PowerShell", Content: []byte(bypass)}) {
		t.Fatal("a high AMSI bypass must be refused in block mode")
	}
	got := o.all()
	if len(got) != 1 || !strings.Contains(got[0], "event=script_scan action=blocked severity=high") ||
		!strings.Contains(got[0], "pid=200") || len(killed) != 0 {
		t.Fatalf("lines %q killed %v", got, killed)
	}
	// PowerShell asks again for the same block: refused again, reported once,
	// and the AMSI ETW copy of it reports nothing more
	if !s.Judge(ctx, Script{PID: 200, Image: ps, Content: []byte(bypass)}) {
		t.Fatal("the cached verdict must still refuse")
	}
	s.scan(ctx, Script{PID: 200, Image: ps, Content: []byte(bypass)})
	if len(o.all()) != 1 || len(killed) != 0 {
		t.Fatalf("lines %q killed %v", o.all(), killed)
	}

	if s.Judge(ctx, Script{PID: 201, Image: ps, Content: []byte(harmles)}) || len(o.all()) != 1 {
		t.Fatalf("harmless: %q", o.all())
	}
	if !s.Judge(ctx, Script{PID: 202, Image: ps, Content: []byte("Write-Host " + TestMarker)}) {
		t.Fatal("the test marker must be refused in block mode")
	}
	if l := o.all(); len(l) != 2 || !strings.Contains(l[1], "siem/amsi_test") {
		t.Fatalf("marker: %q", l)
	}

	// detect: reported, never refused
	action = "detect"
	if s.Judge(ctx, Script{PID: 300, Image: ps, Content: []byte(bypass + " ")}) {
		t.Fatal("detect mode must let it run")
	}
	if l := o.all(); len(l) != 3 || !strings.Contains(l[2], "action=detected") {
		t.Fatalf("detect: %q", l)
	}
	// the verdict cache is per mode: switching to block refuses it at once
	action = "block"
	if !s.Judge(ctx, Script{PID: 301, Image: ps, Content: []byte(bypass + " ")}) {
		t.Fatal("block after detect must refuse")
	}

	excluded = ps
	if s.Judge(ctx, Script{PID: 400, Image: ps, Content: []byte(bypass + "  ")}) {
		t.Fatal("an excluded program is not judged")
	}
	excluded = ""
	if s.Judge(ctx, Script{PID: 1, Image: ps, Content: []byte(bypass + "   ")}) {
		t.Fatal("the agent itself is never refused")
	}
	action = "off"
	if s.Judge(ctx, Script{PID: 500, Image: ps, Content: []byte(bypass + "    ")}) {
		t.Fatal("off judges nothing")
	}
}
