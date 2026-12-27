package mlscan

import (
	"reflect"
	"strings"
	"testing"
)

var injectionImports = []string{"OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}

func TestExplainAddsCapabilityToFlaggedPE(t *testing.T) {
	v := Verdict{Kind: "pe", Level: "suspicious", Score: 0.9, Threshold: 0.8}
	explain(&v, injectionImports)
	if len(v.Reasons) != 1 || !strings.Contains(v.Reasons[0], "T1055") || !strings.Contains(v.Reasons[0], "CreateRemoteThread") {
		t.Fatalf("reasons = %v", v.Reasons)
	}
	if v.Level != "suspicious" || v.Score != 0.9 || v.Certain {
		t.Fatalf("explain changed the verdict: %+v", v)
	}
}

func TestExplainLeavesCleanVerdictAlone(t *testing.T) {
	v := Verdict{Kind: "pe", Level: "clean", Score: 0.1}
	explain(&v, injectionImports)
	if len(v.Reasons) != 0 {
		t.Fatalf("clean verdict got reasons %v", v.Reasons)
	}
}

func TestExplainKeepsExistingReasons(t *testing.T) {
	v := Verdict{Kind: "pe", Level: "malicious", Reasons: []string{"earlier"}}
	explain(&v, append(injectionImports, "URLDownloadToFileW", "WinExec"))
	if len(v.Reasons) != 3 || v.Reasons[0] != "earlier" {
		t.Fatalf("reasons = %v", v.Reasons)
	}
}

func TestExplainWithoutCapabilities(t *testing.T) {
	v := Verdict{Kind: "pe", Level: "malicious"}
	explain(&v, []string{"GetTickCount", "ExitProcess"})
	if v.Reasons != nil {
		t.Fatalf("reasons = %v", v.Reasons)
	}
	explain(&v, nil)
	if !reflect.DeepEqual(v, Verdict{Kind: "pe", Level: "malicious"}) {
		t.Fatalf("verdict = %+v", v)
	}
}
