//go:build windows

package filetrust

import (
	"os"
	"path/filepath"
	"testing"
)

func system32(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}

// Windows' own binaries are signed, embedded or by catalog: both must verify.
func TestVerifyWindowsBinaries(t *testing.T) {
	for _, name := range []string{"kernel32.dll", "notepad.exe", "ntdll.dll"} {
		p := system32(name)
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s: %v", p, err)
		}
		st, pub := verifyFile(p)
		if st != StatusVerified && st != StatusCatalog {
			t.Errorf("%s: status %q (publisher %q), want verified or catalog", name, st, pub)
		}
	}
}

func TestVerifyTamperedCopy(t *testing.T) {
	// a program with an embedded signature (most of System32 is catalog-signed)
	var src string
	for _, p := range []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Windows Defender\MpCmdRun.exe`),
		system32("mrt.exe"), system32("OneDriveSetup.exe"), system32("smartscreen.exe"),
	} {
		if st, _ := verifyFile(p); st == StatusVerified {
			src = p
			break
		}
	}
	if src == "" {
		t.Skip("no embedded-signed program found")
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Skip(err)
	}
	data[len(data)/3] ^= 0xff // inside the signed range
	p := filepath.Join(t.TempDir(), "notepad.exe")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := verifyFile(p); st != StatusInvalid {
		t.Fatalf("tampered copy: status %q, want invalid", st)
	}
}

func TestVerifyUnsigned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.exe")
	if err := os.WriteFile(p, []byte("MZ\x90\x00 not a program"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := verifyFile(p)
	if st != StatusUnsigned && st != "" {
		t.Fatalf("status %q, want unsigned", st)
	}
}

func TestReadZone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dl.exe")
	if err := os.WriteFile(p, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if z, _, _ := readZone(p); z != ZoneNone {
		t.Fatalf("no stream: zone %d", z)
	}
	if err := os.WriteFile(p+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://h/dl.exe\r\n"), 0o644); err != nil {
		t.Skipf("no alternate data streams here: %v", err)
	}
	z, h, _ := readZone(p)
	if z != 3 || h != "https://h/dl.exe" {
		t.Fatalf("zone %d host %q", z, h)
	}
}
