package apicap

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func ids(cs []Capability) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return out
}

func TestMatchRemoteInjection(t *testing.T) {
	got := Match([]string{"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CloseHandle"})
	if !reflect.DeepEqual(ids(got), []string{"remote-injection"}) {
		t.Fatalf("ids = %v", ids(got))
	}
	c := got[0]
	if c.Attack != "T1055" {
		t.Errorf("attack = %q", c.Attack)
	}
	if !reflect.DeepEqual(c.APIs, []string{"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}) {
		t.Errorf("apis = %v", c.APIs)
	}
}

func TestMatchNeedsEveryGroup(t *testing.T) {
	// allocation and write without a way to run the code: no match
	if got := Match([]string{"VirtualAllocEx", "WriteProcessMemory"}); len(got) != 0 {
		t.Fatalf("partial chain matched: %v", ids(got))
	}
}

func TestMatchNormalizesNames(t *testing.T) {
	// Zw is Nt, A/W suffixes and case do not matter
	got := Match([]string{"zwallocatevirtualmemory", "ZwWriteVirtualMemory", "NtCreateThreadEx"})
	if !reflect.DeepEqual(ids(got), []string{"remote-injection"}) {
		t.Fatalf("ids = %v", ids(got))
	}
	got = Match([]string{"SetWindowsHookExW", "CallNextHookEx", "GetKeyNameTextA"})
	if !reflect.DeepEqual(ids(got), []string{"keylogging"}) {
		t.Fatalf("ids = %v", ids(got))
	}
}

func TestMatchNameEndingInAIsNotStripped(t *testing.T) {
	// GetRawInputData ends in "a" but is not an ANSI variant; it must still
	// resolve to itself and not break other lookups
	if got := Match([]string{"GetRawInputData"}); len(got) != 0 {
		t.Fatalf("ids = %v", ids(got))
	}
}

func TestMatchAlternativePatternsReportOnce(t *testing.T) {
	// both keylogging patterns present: one capability
	got := Match([]string{"SetWindowsHookExA", "CallNextHookEx", "GetKeyboardState",
		"GetAsyncKeyState", "GetForegroundWindow", "GetWindowTextW"})
	if !reflect.DeepEqual(ids(got), []string{"keylogging"}) {
		t.Fatalf("ids = %v", ids(got))
	}
}

func TestMatchEachPattern(t *testing.T) {
	cases := map[string][]string{
		"thread-hijacking":  {"OpenThread", "SuspendThread", "Wow64SetThreadContext", "ResumeThread", "WriteProcessMemory"},
		"process-hollowing": {"CreateProcessW", "NtUnmapViewOfSection", "WriteProcessMemory", "SetThreadContext", "ResumeThread"},
		"screen-capture":    {"GetDesktopWindow", "GetWindowDC", "BitBlt", "CreateCompatibleBitmap", "GetDIBits"},
		"clipboard-hijack":  {"GetClipboardData", "SetClipboardData", "AddClipboardFormatListener"},
		"lsass-dump":        {"MiniDumpWriteDump", "OpenProcess", "CreateToolhelp32Snapshot"},
		"token-theft":       {"OpenProcessToken", "DuplicateTokenEx", "CreateProcessWithTokenW"},
		"anti-debug":        {"CheckRemoteDebuggerPresent", "NtSetInformationThread"},
		"download-execute":  {"URLDownloadToFileW", "ShellExecuteW"},
		"file-encryption":   {"CryptAcquireContextW", "CryptEncrypt", "FindFirstFileExW", "FindNextFileW", "MoveFileExW"},
		"service-install":   {"OpenSCManagerW", "CreateServiceW", "StartServiceW"},
		"process-killing":   {"CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "TerminateProcess"},
		"driver-load":       {"RtlAdjustPrivilege", "ZwLoadDriver"},
	}
	for want, imports := range cases {
		got := Match(imports)
		if !reflect.DeepEqual(ids(got), []string{want}) {
			t.Errorf("%s: ids = %v", want, ids(got))
		}
	}
}

func TestMatchOrderIsStable(t *testing.T) {
	imports := []string{"URLDownloadToFileA", "WinExec", "VirtualAllocEx", "WriteProcessMemory", "QueueUserAPC"}
	got := ids(Match(imports))
	want := []string{"remote-injection", "download-execute"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ids = %v, want %v (table order)", got, want)
	}
}

func TestReason(t *testing.T) {
	c := Match([]string{"URLDownloadToFileA", "WinExec"})[0]
	r := c.Reason()
	for _, s := range []string{"T1105", "URLDownloadToFileA", "WinExec"} {
		if !strings.Contains(r, s) {
			t.Errorf("reason %q lacks %q", r, s)
		}
	}
}

func TestImportsOfFixture(t *testing.T) {
	data, err := os.ReadFile("../yara/testdata/differential/fixtures/pe64.exe")
	if err != nil {
		t.Skip(err)
	}
	imps := Imports(data)
	has := map[string]bool{}
	for _, s := range imps {
		has[s] = true
	}
	for _, s := range []string{"GetTickCount", "ExitProcess", "MessageBoxA"} {
		if !has[s] {
			t.Errorf("imports %v lack %s", imps, s)
		}
	}
	if got := Match(imps); len(got) != 0 {
		t.Errorf("benign fixture matched %v", ids(got))
	}
}

func TestImportsOfNonPE(t *testing.T) {
	if got := Imports([]byte("not a PE")); got != nil {
		t.Fatalf("got %v", got)
	}
	if got := Imports([]byte("MZ\x00\x00 truncated")); got != nil {
		t.Fatalf("got %v", got)
	}
}
