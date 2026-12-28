//go:build windows

package task

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The collectors ran as SYSTEM `powershell -Command "<script>"`, and five
// Sigma rules fired on every live-response collection. A script file under
// the agent's state folder is what the worker recognises as the agent's own
// run (worker/worker/agent_self.py).
func TestPowerShellCollectorRunsAScriptFile(t *testing.T) {
	dir := t.TempDir()
	cmd, cleanup, err := psCommand(context.Background(), dir, "'x'")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(cmd.Args, "-Command") || slices.Contains(cmd.Args, "-EncodedCommand") {
		t.Fatalf("script on the command line: %q", cmd.Args)
	}
	i := slices.Index(cmd.Args, "-File")
	if i < 0 || i+1 >= len(cmd.Args) {
		t.Fatalf("no -File: %q", cmd.Args)
	}
	path := cmd.Args[i+1]
	if filepath.Dir(path) != filepath.Join(dir, "scripts") || !strings.HasSuffix(path, ".ps1") {
		t.Fatalf("script %q is not a .ps1 in %s", path, filepath.Join(dir, "scripts"))
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(body), "\xef\xbb\xbf") || !strings.Contains(string(body), "'x'") ||
		!strings.Contains(string(body), "exit 0") {
		t.Fatalf("script body: %q", body)
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("script left behind: %v", err)
	}
}

func TestPowerShellCollectorEmitsRows(t *testing.T) {
	if _, err := os.Stat(filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)); err != nil {
		t.Skip("no Windows PowerShell")
	}
	old := ScriptDir
	ScriptDir = t.TempDir()
	defer func() { ScriptDir = old }()
	var rows []map[string]any
	err := emitPowerShell(context.Background(),
		`ConvertTo-Json -InputObject @([pscustomobject]@{ Name = 'a' }, [pscustomobject]@{ Name = 'b' })`,
		func(r map[string]any) error { rows = append(rows, r); return nil })
	if err != nil || len(rows) != 2 || rows[1]["Name"] != "b" {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	left, _ := filepath.Glob(filepath.Join(ScriptDir, "scripts", "*"))
	if len(left) != 0 {
		t.Fatalf("scripts left behind: %v", left)
	}
}
