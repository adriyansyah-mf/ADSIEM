//go:build windows

package ransomguard

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestNetAPIStructLayouts(t *testing.T) {
	if unsafe.Sizeof(fileInfo3{}) != 32 || unsafe.Sizeof(sessionInfo10{}) != 24 {
		t.Fatalf("FILE_INFO_3 %d, SESSION_INFO_10 %d", unsafe.Sizeof(fileInfo3{}), unsafe.Sizeof(sessionInfo10{}))
	}
}

// The real calls on this host: an elevated run lists (usually no) open
// files and sessions; without elevation Windows refuses NetFileEnum.
func TestNetAPIEnumeratesOnThisHost(t *testing.T) {
	files, err := netAPI{}.openFiles()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Skip("NetFileEnum needs Administrators")
	}
	if err != nil {
		t.Fatal(err)
	}
	sess, err := netAPI{}.sessions()
	if err != nil && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatal(err)
	}
	t.Logf("%d open files, %d sessions", len(files), len(sess))
}
