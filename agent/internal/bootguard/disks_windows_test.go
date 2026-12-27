//go:build windows

package bootguard

import (
	"strings"
	"testing"
)

// Opening a disk with no access rights needs no elevation: every Windows
// host has PhysicalDrive0.
func TestPhysicalListsTheSystemDisk(t *testing.T) {
	disks, err := Physical{}.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(disks) == 0 {
		t.Fatal("no physical disk found")
	}
	if !strings.HasPrefix(disks[0], `\\.\PhysicalDrive`) {
		t.Fatalf("disk name %q", disks[0])
	}
}
