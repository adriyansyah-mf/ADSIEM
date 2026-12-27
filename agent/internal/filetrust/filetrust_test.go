package filetrust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseZoneIdentifier(t *testing.T) {
	for _, tc := range []struct {
		name, in      string
		zone          int
		host, referer string
	}{
		{"browser download", "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://ex.org/p\r\nHostUrl=https://ex.org/a.zip\r\n",
			3, "https://ex.org/a.zip", "https://ex.org/p"},
		{"zone only", "[ZoneTransfer]\nZoneId=4\n", 4, "", ""},
		{"bom and spaces", "\xef\xbb\xbf[ZoneTransfer]\n ZoneId = 3 \n", 3, "", ""},
		{"out of range", "[ZoneTransfer]\nZoneId=9\n", ZoneNone, "", ""},
		{"garbage", "not a stream", ZoneNone, "", ""},
		{"empty", "", ZoneNone, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z, h, r := ParseZoneIdentifier([]byte(tc.in))
			if z != tc.zone || h != tc.host || r != tc.referer {
				t.Fatalf("got (%d, %q, %q), want (%d, %q, %q)", z, h, r, tc.zone, tc.host, tc.referer)
			}
		})
	}
}

func TestParseZoneIdentifierUTF16(t *testing.T) {
	s := "[ZoneTransfer]\r\nZoneId=3\r\n"
	b := []byte{0xff, 0xfe}
	for _, c := range s {
		b = append(b, byte(c), 0)
	}
	if z, _, _ := ParseZoneIdentifier(b); z != 3 {
		t.Fatalf("zone %d, want 3", z)
	}
}

func TestParseZoneIdentifierClipsURL(t *testing.T) {
	_, h, _ := ParseZoneIdentifier([]byte("ZoneId=3\nHostUrl=" + strings.Repeat("a", 5000)))
	if len(h) != 512 {
		t.Fatalf("host url length %d, want 512", len(h))
	}
}

func TestLookupInnerFileTakesContainerZone(t *testing.T) {
	var verified, zoned []string
	c := &Checker{
		verify: func(p string) (string, string) { verified = append(verified, p); return StatusVerified, "X" },
		zoneOf: func(p string) (int, string, string) {
			zoned = append(zoned, p)
			return ZoneInternet, "https://h/x.zip", ""
		},
	}
	zip := filepath.Join(t.TempDir(), "x.zip") // unpack.Outer wants the container on disk
	if err := os.WriteFile(zip, []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := c.Lookup(zip+"|inner.exe", "s1", []byte("MZ not a real pe"))
	if !in.PE || in.Zone != ZoneInternet || in.HostURL != "https://h/x.zip" {
		t.Fatalf("info %+v", in)
	}
	if len(zoned) != 1 || zoned[0] != zip {
		t.Fatalf("zone read for %v, want the container", zoned)
	}
	if len(verified) != 0 {
		t.Fatalf("a file inside a container was verified: %v", verified)
	}
	if in.Status != StatusUnsigned {
		t.Fatalf("status %q, want unsigned (no embedded signature)", in.Status)
	}
}

func TestLookupCaches(t *testing.T) {
	n := 0
	c := &Checker{
		verify: func(string) (string, string) { n++; return StatusUnsigned, "" },
		zoneOf: func(string) (int, string, string) { return ZoneNone, "", "" },
	}
	for i := 0; i < 3; i++ {
		c.Lookup("/tmp/a.exe", "s", []byte("MZ"))
	}
	if canVerify && n != 1 {
		t.Fatalf("verified %d times, want 1", n)
	}
}

func TestLookupNotPE(t *testing.T) {
	c := &Checker{zoneOf: func(string) (int, string, string) { return ZoneNone, "", "" }}
	in := c.Lookup("/tmp/a.sh", "s", []byte("#!/bin/sh"))
	if in.PE || in.Status != "" {
		t.Fatalf("info %+v", in)
	}
	if in.Fields() != "" {
		t.Fatalf("fields %q, want none", in.Fields())
	}
}

func TestFields(t *testing.T) {
	in := Info{PE: true, Status: StatusVerified, Publisher: `Acme "Corp"`, Zone: 3, HostURL: "https://h/a"}
	want := ` signature=verified signer="Acme \"Corp\"" zone=3 origin_url="https://h/a"`
	if got := in.Fields(); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestPathSignatureCaches(t *testing.T) {
	n := 0
	c := &Checker{verify: func(string) (string, string) { n++; return StatusVerified, "Acme" }}
	p := filepath.Join(t.TempDir(), "a.dll")
	if err := os.WriteFile(p, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if st, pub := c.PathSignature(p); st != StatusVerified || pub != "Acme" {
			t.Fatalf("got %q %q", st, pub)
		}
	}
	if n != 1 {
		t.Fatalf("verified %d times, want 1", n)
	}
	if err := os.WriteFile(p, []byte("MZ changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.PathSignature(p)
	if n != 2 {
		t.Fatalf("a changed file was not verified again (%d)", n)
	}
	if st, _ := c.PathSignature(filepath.Join(t.TempDir(), "gone.dll")); st != "" {
		t.Fatalf("missing file: %q", st)
	}
}

func TestSightingsOncePerDay(t *testing.T) {
	var lines []string
	now := time.Unix(1000, 0)
	s := &Sightings{Push: func(lt, l string) {
		if lt != LogTypeSighting {
			t.Fatalf("log type %s", lt)
		}
		lines = append(lines, l)
	}, Signature: func(string) (string, string) { return StatusUnsigned, "" }, now: func() time.Time { return now }}
	s.Seen("/opt/tools/x", "aa", 10)
	s.Seen("/tmp/renamed", "aa", 10)
	s.Seen("/opt/tools/y", "bb", 20)
	if len(lines) != 2 || lines[0] != `event=program_seen sha256=aa path="/opt/tools/x" size=10 signature=unsigned` {
		t.Fatalf("lines %q", lines)
	}
	now = now.Add(25 * time.Hour)
	s.Seen("/opt/tools/x", "aa", 10)
	if len(lines) != 3 {
		t.Fatalf("not reported again after a day: %q", lines)
	}
}
