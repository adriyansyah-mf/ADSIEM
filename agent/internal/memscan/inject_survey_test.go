package memscan

import (
	"os"
	"testing"
)

// TestInjectionSurvey runs the injection and tamper checks over every
// process of this host and lists what they report: on a clean machine that
// is the false-positive count. Opt-in (MEMSCAN_SURVEY=1); run as root /
// SYSTEM to see every process.
func TestInjectionSurvey(t *testing.T) {
	if os.Getenv("MEMSCAN_SURVEY") == "" {
		t.Skip("set MEMSCAN_SURVEY=1")
	}
	procs, err := Processes()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range procs {
		for _, e := range InspectProcess(p.PID, p.Image) {
			t.Logf("%s", e.Line())
			found++
		}
	}
	t.Logf("%d processes, %d findings", len(procs), found)
}
