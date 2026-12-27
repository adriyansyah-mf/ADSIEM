//go:build windows

package appcontrol

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A quarantined file's name reaches the App Control script, which runs as
// SYSTEM. PowerShell closes a single-quoted string on U+2018..U+201B as well
// as on the ASCII apostrophe; none of them may end the literal.
func TestPSQuoteKeepsEveryQuoteInsideTheString(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "ran")
	for _, q := range []string{"'", "‘", "’", "‚", "‛"} {
		name := "x" + q + "; New-Item -ItemType File -Path '" + canary + "'; " + q + ".exe"
		script := "[Console]::OutputEncoding = [Text.Encoding]::UTF8\nWrite-Output " + psQuote(name) + "\n"
		ps1 := filepath.Join(dir, "run.ps1")
		os.WriteFile(ps1, append([]byte{0xEF, 0xBB, 0xBF}, script...), 0o600)
		out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", ps1).CombinedOutput()
		if _, serr := os.Stat(canary); serr == nil {
			t.Fatalf("quote %U: the name ran as code\n%s", []rune(q)[0], out)
		}
		if err != nil {
			t.Fatalf("quote %U: %v\n%s", []rune(q)[0], err, out)
		}
		if got := strings.TrimSpace(string(out)); got != name {
			t.Fatalf("quote %U: got %q want %q", []rune(q)[0], got, name)
		}
	}
}
