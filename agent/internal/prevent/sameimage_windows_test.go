//go:build windows

package prevent

import "testing"

func TestSameImageGuardsAgainstAReusedPID(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{`C:\Users\bob\Downloads\evil.exe`, `c:\users\bob\downloads\EVIL.EXE`, true},
		{`\?\C:\Users\bob\Downloads\evil.exe`, `C:\Users\bob\Downloads\evil.exe`, true},
		{`C:\Users\BOBSMI~1\Downloads\evil.exe`, `C:\Users\bobsmith\Downloads\evil.exe`, true},
		{`C:\Windows\System32\svchost.exe`, `C:\Users\bob\Downloads\evil.exe`, false},
	} {
		if got := sameImage(c.a, c.b); got != c.same {
			t.Errorf("sameImage(%q, %q) = %v, want %v", c.a, c.b, got, c.same)
		}
	}
}
