package bootguard

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type memDisks struct {
	data   map[string][]byte
	writes int
	wErr   error
}

func (m *memDisks) List() ([]string, error) {
	var out []string
	for d := range m.data {
		out = append(out, d)
	}
	return out, nil
}

func (m *memDisks) Read(disk string, n int) ([]byte, error) {
	b, ok := m.data[disk]
	if !ok {
		return nil, errors.New("gone")
	}
	return append([]byte(nil), b[:n]...), nil
}

func (m *memDisks) Write(disk string, b []byte) error {
	if m.wErr != nil {
		return m.wErr
	}
	m.writes++
	copy(m.data[disk], b)
	return nil
}

type lines struct{ got []string }

func (l *lines) push(lt, line string) {
	if lt != LogType {
		panic(lt)
	}
	l.got = append(l.got, line)
}

func (l *lines) take() []string { g := l.got; l.got = nil; return g }

// windowsMBR is a disk whose sector 0 carries Windows' boot code strings and
// one NTFS partition.
func windowsMBR() []byte {
	b := make([]byte, Size)
	copy(b[0x163:], "Invalid partition table\x00Error loading operating system\x00Missing operating system")
	b[446+4] = 0x07 // NTFS
	b[446+8] = 0x00
	b[446+9] = 0x08
	b[510], b[511] = 0x55, 0xAA
	return b
}

func newGuard(t *testing.T, disks *memDisks, mode string) (*Guard, *lines) {
	var out lines
	return &Guard{Disks: disks, Dir: t.TempDir(), Push: out.push, Mode: func() string { return mode },
		RecentAttack: func() bool { return true }}, &out
}

func TestFirstLookIsTheBaseline(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	g.Check()
	if len(out.got) != 0 || d.writes != 0 {
		t.Fatalf("lines %q writes %d", out.got, d.writes)
	}
}

func TestForeignBootCodeIsPutBackInStopMode(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	orig := append([]byte(nil), d.data["disk0"]...)
	// Petya-style: its own loader over the boot code, the signature kept
	for i := 0; i < 446; i++ {
		d.data["disk0"][i] = byte(0x90 + i%7)
	}
	g.Check()
	if d.writes != 1 || !bytes.Equal(d.data["disk0"], orig) {
		t.Fatalf("not restored (writes %d)", d.writes)
	}
	got := out.take()
	if len(got) != 1 || !strings.Contains(got[0], "event=boot_record action=restored disk=disk0 regions=boot_code suspicious=true") {
		t.Fatalf("lines %q", got)
	}
	g.Check()
	if len(out.got) != 0 {
		t.Fatalf("after restore: %q", out.got)
	}
}

func TestWipedPartitionTableIsPutBack(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	for i := 446; i < 512; i++ {
		d.data["disk0"][i] = 0
	}
	g.Check()
	if d.writes != 1 || d.data["disk0"][510] != 0x55 || !strings.Contains(out.got[0], "regions=partition_table,signature") {
		t.Fatalf("writes %d lines %q", d.writes, out.got)
	}
}

func TestReportModeOnlyReportsOnce(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "report")
	g.Check()
	copy(d.data["disk0"], bytes.Repeat([]byte{0xCC}, 446))
	g.Check()
	g.Check()
	got := out.take()
	if d.writes != 0 || len(got) != 1 || !strings.Contains(got[0], "action=changed") || !strings.Contains(got[0], "suspicious=true") {
		t.Fatalf("writes %d lines %q", d.writes, got)
	}
	// switching to stop restores the kept baseline
	g.Mode = func() string { return "stop" }
	g.Check()
	if d.writes != 1 {
		t.Fatalf("writes %d", d.writes)
	}
}

func TestLegitBootloaderChangeIsReportedAndAccepted(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	// GRUB installed over it
	b := d.data["disk0"]
	for i := 0; i < 446; i++ {
		b[i] = 0
	}
	copy(b[0x180:], "GRUB \x00Geom\x00Hard Disk\x00Read\x00 Error")
	g.Check()
	got := out.take()
	if d.writes != 0 || len(got) != 1 || !strings.Contains(got[0], "action=changed") || !strings.Contains(got[0], "suspicious=false") {
		t.Fatalf("writes %d lines %q", d.writes, got)
	}
	g.Check()
	if len(out.got) != 0 {
		t.Fatalf("the new boot code must be the baseline now: %q", out.got)
	}
}

func TestGPTChangeIsReportedNotRestored(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	copy(d.data["disk0"][512:], "EFI PART changed header")
	g.Check()
	if d.writes != 0 || len(out.got) != 1 || !strings.Contains(out.got[0], "regions=gpt") {
		t.Fatalf("writes %d lines %q", d.writes, out.got)
	}
}

func TestRestoreFailureIsReported(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.Check()
	copy(d.data["disk0"], bytes.Repeat([]byte{0xCC}, 446))
	d.wErr = errors.New("Access is denied.")
	g.Check()
	if len(out.got) != 1 || !strings.Contains(out.got[0], "action=failed") || !strings.Contains(out.got[0], "Access is denied.") {
		t.Fatalf("lines %q", out.got)
	}
}

func TestOffDoesNothing(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "off")
	g.Check()
	copy(d.data["disk0"], bytes.Repeat([]byte{0xCC}, 446))
	g.Check()
	if len(out.got) != 0 || d.writes != 0 {
		t.Fatalf("lines %q", out.got)
	}
}

func TestProtectiveMBRWithEmptyBootCodeIsKnown(t *testing.T) {
	b := make([]byte, 512)
	b[446+4] = 0xEE
	b[510], b[511] = 0x55, 0xAA
	if !knownBootCode(b) {
		t.Fatal("a GPT protective MBR with no boot code is normal")
	}
	b[446+4] = 0x07
	if knownBootCode(b) {
		t.Fatal("empty boot code on an MBR disk is not")
	}
}

// Unknown boot code without a ransomware detection around it is reported,
// never written over: a full-disk encryption product's pre-boot loader
// looks just as unknown, and putting Windows' MBR back would leave the
// disk unbootable.
func TestForeignBootCodeWithoutAnAttackIsOnlyReported(t *testing.T) {
	d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
	g, out := newGuard(t, d, "stop")
	g.RecentAttack = func() bool { return false }
	g.Check()
	copy(d.data["disk0"], bytes.Repeat([]byte{0xCC}, 446))
	g.Check()
	if d.writes != 0 || len(out.got) != 1 || !strings.Contains(out.got[0], "action=changed") ||
		!strings.Contains(out.got[0], "suspicious=true") {
		t.Fatalf("writes %d lines %q", d.writes, out.got)
	}
	// nor is a wiped partition table: a disk swapped or reinitialised by an
	// admin looks the same, and the baseline would overwrite its data
	for i := 446; i < 512; i++ {
		d.data["disk0"][i] = 0
	}
	g.Check()
	if d.writes != 0 {
		t.Fatalf("wiped table restored without an attack: writes %d", d.writes)
	}
}

// A whole disk formatted as a volume (LUKS, LVM, a filesystem) has no boot
// signature and no partition table; it is the new normal even during an
// attack, never written over.
func TestVolumeHeaderOnTheWholeDiskBecomesTheBaseline(t *testing.T) {
	headers := map[string]func(b []byte){
		"luks":  func(b []byte) { copy(b, "LUKS\xba\xbe\x00\x02") },
		"lvm":   func(b []byte) { copy(b[512:], "LABELONE") },
		"ext4":  func(b []byte) { b[1024+56], b[1024+57] = 0x53, 0xEF },
		"xfs":   func(b []byte) { copy(b, "XFSB") },
		"ntfs":  func(b []byte) { copy(b[3:], "NTFS    ") },
		"fat32": func(b []byte) { copy(b[82:], "FAT32   ") },
	}
	for name, write := range headers {
		t.Run(name, func(t *testing.T) {
			d := &memDisks{data: map[string][]byte{"disk0": windowsMBR()}}
			g, out := newGuard(t, d, "stop")
			g.Check()
			b := make([]byte, Size)
			write(b)
			d.data["disk0"] = b
			g.Check()
			if d.writes != 0 || len(out.got) != 1 || !strings.Contains(out.got[0], "suspicious=false") {
				t.Fatalf("writes %d lines %q", d.writes, out.got)
			}
			g.Check()
			if len(out.got) != 1 {
				t.Fatalf("the volume must be the baseline now: %q", out.got)
			}
		})
	}
}

func TestEncryptionLoadersAreKnown(t *testing.T) {
	for _, m := range []string{"VeraCrypt Boot Loader", "TrueCrypt Boot Loader", "DiskCryptor", "BOOTMGR is missing", "NTLDR"} {
		b := make([]byte, 512)
		copy(b[40:], m)
		b[510], b[511] = 0x55, 0xAA
		if !knownBootCode(b) {
			t.Errorf("%q not known", m)
		}
	}
}
