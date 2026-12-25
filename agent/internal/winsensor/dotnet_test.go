package winsensor

import (
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/etw"
)

func moduleEv(pid uint32, il, native, flags string) *etw.Event {
	return &etw.Event{Provider: dotnetProvider, ID: dotnetModuleLoad, PID: pid, Props: []etw.Property{
		{Name: "ModuleILPath", Value: il}, {Name: "ModuleNativePath", Value: native}, {Name: "ModuleFlags", Value: flags},
	}}
}

func TestDotNetModuleLoad(t *testing.T) {
	j := joiner()
	j.remember(&process{pid: 4242, image: `C:\Windows\System32\rundll32.exe`, user: `CORP\alice`})
	d := newDotNetTracker(j, 999)
	now := time.Now()
	got := d.moduleLoad(moduleEv(4242, "Seatbelt", "", "8"), now)
	want := `event=dotnet_memory_assembly pid=4242 image="C:\\Windows\\System32\\rundll32.exe" user="CORP\\alice" assembly="Seatbelt"`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if again := d.moduleLoad(moduleEv(4242, "Seatbelt", "", "8"), now.Add(time.Hour)); again != "" {
		t.Fatalf("repeat within a day: %s", again)
	}
	for name, ev := range map[string]*etw.Event{
		"file on disk":      moduleEv(4242, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll`, "", "8"),
		"ngen image":        moduleEv(4242, "System", `C:\Windows\assembly\NativeImages_v4.0.30319_64\System\System.ni.dll`, "10"),
		"dynamic module":    moduleEv(4242, "RefEmit_InMemoryManifestModule", "", "0xC"),
		"the agent itself":  moduleEv(999, "Payload", "", "8"),
		"another event":     {Provider: dotnetProvider, ID: 154, PID: 4242},
		"empty module path": moduleEv(4242, "", "", "8"),
	} {
		if l := d.moduleLoad(ev, now); l != "" {
			t.Errorf("%s reported: %s", name, l)
		}
	}
}
