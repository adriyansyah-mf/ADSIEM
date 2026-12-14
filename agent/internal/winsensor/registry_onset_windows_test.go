//go:build windows

package winsensor

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/siem-platform/agent/internal/buffer"
)

// The persistence guard's feed: a Run value set in the user's own hive
// reaches OnSet with where it is, and Quiet sends no line. No admin needed.
func TestRegistryOnSetQuiet(t *testing.T) {
	buf := buffer.New(1000)
	sets := make(chan RegSet, 16)
	reg := StartRegistryWith(buf, RegistryOptions{Quiet: true, OnSet: func(s RegSet) { sets <- s }})
	defer reg.Close()
	time.Sleep(time.Second)

	marker := fmt.Sprintf("siemonset%d", time.Now().UnixNano())
	run, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { run.DeleteValue(marker); run.Close() }()
	if err := run.SetStringValue(marker, `C:\Users\Public\`+marker+`.exe`); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(15 * time.Second)
	for {
		select {
		case s := <-sets:
			if s.Name != marker {
				continue
			}
			if s.Hive != "HKU" || !strings.HasPrefix(s.Key, "S-1-5-21-") ||
				!strings.HasSuffix(s.Key, `\Software\Microsoft\Windows\CurrentVersion\Run`) ||
				s.New != `C:\Users\Public\`+marker+`.exe` || s.NewType != regSZ || s.Existed {
				t.Fatalf("set: %+v", s)
			}
			if _, ok := buf.Pop(); ok {
				t.Fatal("Quiet pushed a line")
			}
			return
		case <-deadline:
			t.Fatal("no OnSet for the Run value")
		}
	}
}
