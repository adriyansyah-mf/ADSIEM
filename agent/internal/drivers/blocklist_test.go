package drivers

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

type fakeReg struct {
	val    uint32
	exists bool
	setErr error
}

func (r *fakeReg) Get() (uint32, bool, error) { return r.val, r.exists, nil }
func (r *fakeReg) Set(v uint32) error {
	if r.setErr != nil {
		return r.setErr
	}
	r.val, r.exists = v, true
	return nil
}
func (r *fakeReg) Delete() error { r.val, r.exists = 0, false; return nil }

func newBlocklist(t *testing.T, reg *fakeReg) (*Blocklist, *[]string) {
	var lines []string
	return &Blocklist{Reg: reg, StatePath: filepath.Join(t.TempDir(), "blocklist.json"),
		Push: func(lt, l string) {
			if lt != BlocklistLogType {
				t.Fatalf("log type %s", lt)
			}
			lines = append(lines, l)
		}}, &lines
}

func TestBlocklistOnThenOffRestoresAnAbsentValue(t *testing.T) {
	reg := &fakeReg{}
	b, lines := newBlocklist(t, reg)
	b.Apply(true)
	if !reg.exists || reg.val != 1 {
		t.Fatalf("not enabled: %+v", reg)
	}
	b.Apply(true) // no change, no line
	b.Apply(false)
	if reg.exists {
		t.Fatalf("absent value not restored: %+v", reg)
	}
	want := []string{"event=driver_blocklist action=enabled previous=absent reboot_required=true",
		"event=driver_blocklist action=restored value=absent"}
	if strings.Join(*lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("lines = %q", *lines)
	}
}

func TestBlocklistOffRestoresAnAdministratorsZero(t *testing.T) {
	reg := &fakeReg{val: 0, exists: true}
	b, _ := newBlocklist(t, reg)
	b.Apply(true)
	// a restart: a new Blocklist reads the saved state
	b2 := &Blocklist{Reg: reg, StatePath: b.StatePath, Push: b.Push}
	b2.Apply(false)
	if !reg.exists || reg.val != 0 {
		t.Fatalf("0 not restored: %+v", reg)
	}
}

func TestBlocklistAlreadyOnIsLeftAsItWas(t *testing.T) {
	reg := &fakeReg{val: 1, exists: true}
	b, lines := newBlocklist(t, reg)
	b.Apply(true)
	b.Apply(false)
	if !reg.exists || reg.val != 1 {
		t.Fatalf("a value Windows or an admin set was changed: %+v", reg)
	}
	if len(*lines) != 0 {
		t.Fatalf("lines for no change: %q", *lines)
	}
}

func TestBlocklistNeverManagedOffDoesNothing(t *testing.T) {
	reg := &fakeReg{val: 0, exists: true}
	b, lines := newBlocklist(t, reg)
	b.Apply(false)
	if reg.val != 0 || len(*lines) != 0 {
		t.Fatalf("touched: %+v %q", reg, *lines)
	}
}

func TestBlocklistTurnedOffAgainIsReEnabled(t *testing.T) {
	reg := &fakeReg{}
	b, lines := newBlocklist(t, reg)
	b.Apply(true)
	reg.val = 0 // someone switched it off in Windows Security
	b.Apply(true)
	if reg.val != 1 || len(*lines) != 2 || !strings.Contains((*lines)[1], "action=reenabled") {
		t.Fatalf("reg %+v lines %q", reg, *lines)
	}
}

func TestBlocklistFailureIsReportedOnce(t *testing.T) {
	reg := &fakeReg{setErr: errors.New("access denied")}
	b, lines := newBlocklist(t, reg)
	b.Apply(true)
	b.Apply(true)
	if len(*lines) != 1 || (*lines)[0] != `event=driver_blocklist action=failed error="access denied"` {
		t.Fatalf("lines = %q", *lines)
	}
}
