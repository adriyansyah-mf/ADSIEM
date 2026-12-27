package amsi

import (
	"bytes"
	"testing"
	"unicode/utf16"
)

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

func TestRequestRoundTrip(t *testing.T) {
	in := Request{PID: 4242, App: "PowerShell_C:\\Windows\\System32\\powershell.exe_10.0", Name: `C:\x\run.ps1`,
		Content: utf16le("Write-Host hi"), Truncated: true, Session: 77}
	out, err := ParseRequest(EncodeRequest(in))
	if err != nil {
		t.Fatal(err)
	}
	if out.PID != in.PID || out.App != in.App || out.Name != in.Name || !bytes.Equal(out.Content, in.Content) ||
		!out.Truncated || out.Session != 77 {
		t.Fatalf("%+v", out)
	}
}

func TestParseRequestRejectsBadInput(t *testing.T) {
	good := EncodeRequest(Request{App: "a", Content: []byte("x")})
	cases := map[string][]byte{
		"short":         good[:10],
		"magic":         append([]byte("XAMI"), good[4:]...),
		"version":       append(append([]byte{}, good[:4]...), append([]byte{2, 0, 0, 0}, good[8:]...)...),
		"lengths":       good[:len(good)-1],
		"odd name size": func() []byte { b := append([]byte{}, good...); b[12] = 1; return b }(),
	}
	for name, b := range cases {
		if _, err := ParseRequest(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReply(t *testing.T) {
	if !bytes.Equal(Reply(true), []byte("SAMR\x01\x00\x00\x00")) || !bytes.Equal(Reply(false), []byte("SAMR\x00\x00\x00\x00")) {
		t.Fatal(Reply(true), Reply(false))
	}
}

func TestTextDecodesUTF16Scripts(t *testing.T) {
	if got := string(Text(utf16le("IEX (New-Object Net.WebClient)"))); got != "IEX (New-Object Net.WebClient)" {
		t.Fatalf("%q", got)
	}
	pe := []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00")
	if got := Text(pe); !bytes.Equal(got, pe) {
		t.Fatalf("a .NET assembly must stay bytes: %q", got)
	}
}
