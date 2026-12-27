//go:build windows

package amsi

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// e2eMarker is scriptscan.TestMarker (not imported: no cycle, same string).
const e2eMarker = "SIEM-AMSI-TEST-6f1d2c7e-3b8a-4f5e-9c0d-1a2b3c4d5e6f"

// On a disposable elevated Windows host (AMSI_E2E=1): the DLL registered in
// HKLM like the agent does, a real powershell.exe refuses a script the
// agent's server calls malicious, runs a harmless one, and runs everything
// again once the provider is removed.
func TestAMSIProviderEndToEnd(t *testing.T) {
	if os.Getenv("AMSI_E2E") != "1" {
		t.Skip("set AMSI_E2E=1 on a disposable elevated Windows host")
	}
	dll, err := os.ReadFile(filepath.Join("provider", "siem_amsi.dll"))
	if err != nil {
		t.Fatalf("build the DLL first (provider/build.sh): %v", err)
	}
	asked := make(chan string, 64)
	srv := &Server{Judge: func(_ context.Context, pid uint32, r Request) bool {
		text := string(Text(r.Content))
		select {
		case asked <- r.App:
		default:
		}
		return strings.Contains(text, e2eMarker)
	}}
	// Stopped and waited for at cleanup: the tests after this one start their
	// own server on the same name.
	startServer(t, srv)
	reg := &Registrar{Dir: t.TempDir(), DLL: dll, Root: registry.LOCAL_MACHINE}
	t.Cleanup(func() {
		if _, err := reg.Uninstall(); err != nil {
			t.Errorf("uninstall: %v", err)
		}
	})
	if _, err := reg.Install(); err != nil {
		t.Fatal(err)
	}
	ps := func(script string) (string, error) {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	out, err := ps("Write-Output 'hello from a harmless script'")
	if err != nil || !strings.Contains(out, "hello from a harmless script") {
		t.Fatalf("harmless script: %v\n%s", err, out)
	}
	select {
	case app := <-asked:
		t.Logf("AMSI asked the agent (app %q)", app)
	case <-time.After(5 * time.Second):
		t.Fatal("PowerShell never asked the provider: is it registered and loaded?")
	}
	out, err = ps("Write-Output '" + e2eMarker + "'")
	if err == nil || !strings.Contains(strings.ToLower(out), "malicious content") {
		t.Fatalf("the marked script must be refused: %v\n%s", err, out)
	}
	t.Logf("refused as expected:\n%s", out)
	reg.Uninstall()
	if out, err := ps("Write-Output '" + e2eMarker + "'"); err != nil {
		t.Fatalf("without the provider the script runs: %v\n%s", err, out)
	}
}
