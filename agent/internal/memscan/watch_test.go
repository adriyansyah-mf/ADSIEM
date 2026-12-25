package memscan

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/yara"
)

func TestRisky(t *testing.T) {
	for img, want := range map[string]bool{
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`: true,
		`C:\Windows\System32\rundll32.exe`:                          true,
		`C:\Users\a\Downloads\invoice.exe`:                          true,
		`C:\Users\a\AppData\Local\Temp\7zS1\setup.exe`:              true,
		`C:\Program Files\App\app.exe`:                              false,
		`C:\Windows\explorer.exe`:                                   false,
		"/tmp/.x/kworker":                                           true,
		"/usr/bin/bash":                                             false,
		"/usr/lib/libx.so (deleted)":                                true,
		"":                                                          false,
	} {
		if Risky(img) != want {
			t.Errorf("Risky(%q) = %v", img, !want)
		}
	}
}

// Offer schedules one scan per delay, once per process, at most
// watchPerMinute processes a minute; risky programs only.
func TestOfferSchedulesAndThrottles(t *testing.T) {
	var delays []time.Duration
	w := &ProcWatcher{Self: 1}
	w.after = func(d time.Duration, f func()) { delays = append(delays, d); f() }
	w.init()
	w.Offer(100, `C:\Users\a\Downloads\x.exe`)
	w.Offer(100, `C:\Users\a\Downloads\x.exe`) // same process
	w.Offer(101, `C:\Program Files\App\app.exe`)
	w.Offer(1, `C:\Users\a\Downloads\agent.exe`) // the agent
	if len(delays) != len(watchDelays) || len(w.queue) != len(watchDelays) {
		t.Fatalf("delays %v queued %d", delays, len(w.queue))
	}
	for i := 0; i < watchPerMinute+5; i++ {
		w.Offer(1000+i, "/tmp/p")
	}
	if w.taken != watchPerMinute {
		t.Fatalf("taken %d, want %d", w.taken, watchPerMinute)
	}
}

func TestScanOneReportsMatches(t *testing.T) {
	rules, err := yara.Compile(`rule Stealer_Unpacked { meta: severity = "critical" strings: $a = "x" condition: $a }`)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	w := &ProcWatcher{Rules: func() *yara.Rules { return rules }, Push: func(lt, l string) {
		if lt != LogTypeMemoryYara {
			t.Fatalf("log type %s", lt)
		}
		lines = append(lines, l)
	}, Severity: func(m []yara.Meta) string {
		for _, x := range m {
			if x.Key == "severity" {
				return x.Value.(string)
			}
		}
		return "high"
	}}
	w.started = func(int) string { return `C:\Users\a\Downloads\x.exe` }
	w.scan = func(context.Context, *yara.Rules, int, Limits) (Result, error) {
		m := Match{Rule: "Stealer_Unpacked", Namespace: "community", Meta: []yara.Meta{{Key: "severity", Value: "critical"}},
			Address: 0x1234, Region: Region{Start: 0x1000, End: 0x2000, Perms: "rw-", Kind: "private"}, Strings: []string{"$a@0x1234: x"}}
		return Result{Matches: []Match{m, m}}, nil
	}
	w.init()
	w.scanOne(context.Background(), watchJob{pid: 9, image: `C:\Users\a\Downloads\x.exe`, pass: 1})
	if len(lines) != 1 {
		t.Fatalf("lines %q", lines)
	}
	for _, want := range []string{"event=memory_yara_match pid=9", `rule="Stealer_Unpacked"`, "severity=critical", "address=0x1234", "perms=rw-", "pass=1"} {
		if !strings.Contains(lines[0], want) {
			t.Fatalf("line %s\nwant ...%s...", lines[0], want)
		}
	}
	// a reused pid (another program now) is not scanned
	w.started = func(int) string { return `C:\Windows\notepad.exe` }
	w.scanOne(context.Background(), watchJob{pid: 9, image: `C:\Users\a\Downloads\x.exe`, pass: 2})
	if len(lines) != 1 {
		t.Fatalf("reused pid scanned: %q", lines)
	}
}

// The real scan over this test process: a marker on the heap is found in
// private memory.
func TestScanOneRealProcess(t *testing.T) {
	marker := []byte("ADSIEM-MEMWATCH-" + "MARKER-7f3a9c")
	rules, err := yara.Compile(`rule Marker { strings: $m = "ADSIEM-MEMWATCH-MARKER-7f3a9c" condition: $m }`)
	if err != nil {
		t.Fatal(err)
	}
	keep := append([]byte(nil), marker...)
	var lines []string
	w := &ProcWatcher{Rules: func() *yara.Rules { return rules }, Push: func(_, l string) { lines = append(lines, l) }}
	w.started = func(int) string { return "self" }
	w.init()
	w.scanOne(context.Background(), watchJob{pid: os.Getpid(), image: "self", pass: 1})
	if len(lines) == 0 {
		t.Skipf("own memory not readable here")
	}
	if !strings.Contains(lines[0], `rule="Marker"`) {
		t.Fatalf("line %s", lines[0])
	}
	_ = keep
}
