package devcontrol

import (
	"path/filepath"
	"strings"
	"testing"
)

type memStore map[string]uint32

func (m memStore) Get(key, name string) (uint32, bool, error) {
	v, ok := m[key+`\`+name]
	return v, ok, nil
}

func (m memStore) Set(key, name string, v uint32, present bool) error {
	if !present {
		delete(m, key+`\`+name)
		return nil
	}
	m[key+`\`+name] = v
	return nil
}

type lines struct{ got []string }

func (l *lines) push(lt, line string) {
	if lt != LogType {
		panic(lt)
	}
	l.got = append(l.got, line)
}

func (l *lines) has(s string) bool {
	for _, x := range l.got {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

var (
	usbW  = keyBase + `\` + classRemovableDisk + `\Deny_Write`
	wpdR1 = keyBase + `\` + classWPD1 + `\Deny_Read`
	wpdW2 = keyBase + `\` + classWPD2 + `\Deny_Write`
)

func newPolicy(t *testing.T, st memStore) (*Policies, *lines) {
	var out lines
	return &Policies{Store: st, StatePath: filepath.Join(t.TempDir(), "devcontrol.json"), Push: out.push}, &out
}

func TestReadOnlyAndPortableBlock(t *testing.T) {
	st := memStore{}
	p, out := newPolicy(t, st)
	p.Apply(Settings{USB: "read_only", Portable: "block"})
	if st[usbW] != 1 || st[wpdR1] != 1 || st[wpdW2] != 1 {
		t.Fatalf("store %v", st)
	}
	if !out.has("action=applied setting=usb_read_only") || !out.has("action=applied setting=portable_block") {
		t.Fatalf("lines %q", out.got)
	}
	out.got = nil
	p.Apply(Settings{USB: "read_only", Portable: "block"})
	if len(out.got) != 0 {
		t.Fatalf("repeat: %q", out.got)
	}
	// an admin's own GPO value removed by someone: set again
	delete(st, usbW)
	p.Apply(Settings{USB: "read_only", Portable: "block"})
	if st[usbW] != 1 || !out.has("action=reapplied setting=usb_read_only") {
		t.Fatalf("lines %q", out.got)
	}
}

func TestOffPutsBackWhatWasThere(t *testing.T) {
	st := memStore{usbW: 0} // a GPO allowed writes explicitly
	p, out := newPolicy(t, st)
	p.Apply(Settings{USB: "read_only", Portable: "block"})
	p.Apply(Settings{USB: "audit", Portable: "audit"})
	if v, ok := st[usbW]; !ok || v != 0 {
		t.Fatalf("usb deny write = %v %v", v, ok)
	}
	if _, ok := st[wpdR1]; ok {
		t.Fatalf("wpd left: %v", st)
	}
	if !out.has("action=restored setting=usb_read_only") {
		t.Fatalf("lines %q", out.got)
	}
	// a fresh guard on the same state has nothing to undo
	p2, out2 := newPolicy(t, st)
	p2.StatePath = p.StatePath
	p2.Apply(Settings{})
	if len(out2.got) != 0 {
		t.Fatalf("lines %q", out2.got)
	}
}

func TestDevicesAreReportedOnceAndAsBlocked(t *testing.T) {
	var out lines
	w := &Watcher{Push: out.push}
	devs := []Device{{Class: ClassPortable, ID: `USB\VID_04E8&PID_6860\R58N`, Name: "Galaxy S23"}}
	w.Seen(devs, Settings{Portable: "audit"})
	w.Seen(devs, Settings{Portable: "audit"})
	if len(out.got) != 1 || !strings.Contains(out.got[0], `action=connected class=portable name="Galaxy S23"`) {
		t.Fatalf("lines %q", out.got)
	}
	w.Seen(nil, Settings{Portable: "block"})
	out.got = nil
	w.Seen(devs, Settings{Portable: "block"})
	if len(out.got) != 1 || !strings.Contains(out.got[0], "action=blocked class=portable") {
		t.Fatalf("lines %q", out.got)
	}
	bt := []Device{{Class: ClassBluetooth, ID: "a4c3f0112233", Name: "JBL Flip"}}
	out.got = nil
	w.Seen(append(devs, bt...), Settings{Portable: "block", Bluetooth: "off"})
	if len(out.got) != 0 {
		t.Fatalf("bluetooth off: %q", out.got)
	}
	w.Seen(append(devs, bt...), Settings{Portable: "block", Bluetooth: "audit"})
	if len(out.got) != 1 || !strings.Contains(out.got[0], "class=bluetooth") {
		t.Fatalf("bluetooth: %q", out.got)
	}
	out.got = nil
	w.Seen(nil, Settings{Portable: "off", Bluetooth: "off"})
	if len(out.got) != 0 {
		t.Fatalf("off: %q", out.got)
	}
}
