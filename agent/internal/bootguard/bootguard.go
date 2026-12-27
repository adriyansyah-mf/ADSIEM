// Package bootguard watches the start of every physical disk: the master
// boot record (boot code, partition table, signature) and the GPT header
// and partition entries. Disk wipers and boot-sector ransomware (Petya,
// NotPetya, WhisperGate, HermeticWiper) overwrite it, then force a reboot;
// without a kernel driver the agent cannot refuse the write, but it can put
// the sector back before the reboot reads it.
//
// The first look at a disk is its baseline, kept in the state directory.
// A change is reported; with the group policy's ransomware_mode stop and a
// confirmed ransomware detection on the host in the last half hour, a
// suspicious one is reverted:
//
//   - boot code that carries none of the strings of a known boot loader
//     (Windows, GRUB, SYSLINUX, LILO) and is not the empty boot code of a
//     GPT protective MBR;
//   - a partition table or boot signature wiped.
//
// Anything else (a boot loader installed, a partition resized, the whole
// disk formatted as a LUKS, LVM or filesystem volume) becomes the
// new baseline after it is reported. GPT changes are reported, never
// written back: Windows and Linux repair a damaged GPT from its backup copy
// at the end of the disk.
package bootguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// LogType of the guard's lines (decoders/boot_record.yaml).
const LogType = "boot_record"

// Size is what is read and kept per disk: 32 KiB, the MBR and the GPT header
// and entries on 512-byte and 4 KiB sector disks alike, a whole number of
// sectors for both.
const Size = 32 << 10

// restoreSize is what a revert writes: the first 4 KiB, one sector of a 4Kn
// disk, eight of a 512-byte one (the MBR and the start of the GPT, all as
// the baseline had them).
const restoreSize = 4096

// Disks reads and writes the start of the physical disks.
type Disks interface {
	List() ([]string, error)
	Read(disk string, n int) ([]byte, error)
	Write(disk string, b []byte) error // at offset 0
}

// Guard keeps the baselines.
type Guard struct {
	Disks Disks
	Dir   string // baselines: <Dir>/<disk>.bin
	Push  func(logType, line string)
	Mode  func() string // the group policy's ransomware_mode: off, report, stop
	// RecentAttack reports a confirmed ransomware detection on this host in
	// the last half hour: only then is anything written back. Unknown boot
	// code is also a disk encryption product's pre-boot loader, and a wiped
	// table is also a disk swapped or reinitialised by an admin (baselines
	// are kept per device name). nil: never.
	RecentAttack func() bool

	mu       sync.Mutex
	reported map[string]string // disk -> hash of the change last reported
}

func fileName(disk string) string {
	r := strings.NewReplacer(`\`, "_", "/", "_", ":", "_", ".", "_")
	return strings.Trim(r.Replace(disk), "_") + ".bin"
}

func short(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func (g *Guard) push(format string, args ...any) {
	if g.Push != nil {
		g.Push(LogType, "event=boot_record "+fmt.Sprintf(format, args...))
	}
}

// markers are strings in the boot code of loaders that write the MBR.
var markers = [][]byte{
	[]byte("Invalid partition table"), []byte("Error loading operating system"), []byte("Missing operating system"),
	[]byte("GRUB"), []byte("Geom"), []byte("SYSLINUX"), []byte("ISOLINUX"), []byte("LILO"),
	[]byte("BOOTMGR"), []byte("NTLDR"),
	// full-disk encryption pre-boot loaders
	[]byte("VeraCrypt"), []byte("TrueCrypt"), []byte("DiskCryptor"), []byte("PGPGUARD"), []byte("SafeGuard"),
}

// knownBootCode: sector 0's boot code is a known loader's, or empty on a GPT
// protective MBR (partition type 0xEE).
func knownBootCode(sector0 []byte) bool {
	code := sector0[:446]
	for _, m := range markers {
		if bytes.Contains(code, m) {
			return true
		}
	}
	empty := bytes.Count(code, []byte{0}) == len(code)
	return empty && sector0[446+4] == 0xEE
}

func changedRegions(old, cur []byte) []string {
	var out []string
	if !bytes.Equal(old[:446], cur[:446]) {
		out = append(out, "boot_code")
	}
	if !bytes.Equal(old[446:510], cur[446:510]) {
		out = append(out, "partition_table")
	}
	if !bytes.Equal(old[510:512], cur[510:512]) {
		out = append(out, "signature")
	}
	if !bytes.Equal(old[512:], cur[512:]) {
		out = append(out, "gpt")
	}
	return out
}

const whyForeign = "boot code of no known boot loader"

// volumeHeader names the volume or filesystem a whole disk now starts with
// ("" for none): an admin's cryptsetup luksFormat, pvcreate or mkfs on the
// whole disk, which drops the partition table and the boot signature.
func volumeHeader(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("LUKS\xba\xbe")):
		return "luks"
	case bytes.HasPrefix(b, []byte("XFSB")):
		return "xfs"
	case bytes.Equal(b[512:520], []byte("LABELONE")):
		return "lvm"
	case b[1024+56] == 0x53 && b[1024+57] == 0xEF:
		return "ext"
	case bytes.Equal(b[3:11], []byte("NTFS    ")):
		return "ntfs"
	case bytes.Equal(b[82:87], []byte("FAT32")), bytes.Equal(b[54:59], []byte("FAT16")), bytes.Equal(b[54:59], []byte("FAT12")):
		return "fat"
	case bytes.Equal(b[3:11], []byte("EXFAT   ")):
		return "exfat"
	}
	return ""
}

// suspicious says why a change looks like a wiper or boot-sector
// ransomware ("" when it does not).
func suspicious(old, cur []byte, regions []string) string {
	if volumeHeader(cur) != "" {
		return ""
	}
	has := func(r string) bool {
		for _, x := range regions {
			if x == r {
				return true
			}
		}
		return false
	}
	switch {
	case has("signature") && (cur[510] != 0x55 || cur[511] != 0xAA):
		return "boot signature removed"
	case has("partition_table") && bytes.Count(cur[446:510], []byte{0}) == 64 &&
		bytes.Count(old[446:510], []byte{0}) != 64:
		return "partition table wiped"
	case has("boot_code") && !knownBootCode(cur):
		return whyForeign
	}
	return ""
}

// Check compares every disk with its baseline (the periodic check).
func (g *Guard) Check() {
	g.mu.Lock()
	defer g.mu.Unlock()
	mode := "report"
	if g.Mode != nil {
		mode = g.Mode()
	}
	if mode == "off" {
		return
	}
	if g.reported == nil {
		g.reported = map[string]string{}
	}
	disks, err := g.Disks.List()
	if err != nil {
		return
	}
	for _, d := range disks {
		g.check(d, mode)
	}
}

func (g *Guard) check(disk, mode string) {
	cur, err := g.Disks.Read(disk, Size)
	if err != nil || len(cur) < Size {
		return
	}
	path := filepath.Join(g.Dir, fileName(disk))
	old, err := os.ReadFile(path)
	if err != nil || len(old) != Size {
		os.MkdirAll(g.Dir, 0o700)
		os.WriteFile(path, cur, 0o600)
		return
	}
	regions := changedRegions(old, cur)
	if len(regions) == 0 {
		delete(g.reported, disk)
		return
	}
	why := suspicious(old, cur, regions)
	sum := short(cur)
	sector0Changed := regions[0] != "gpt"
	attack := g.RecentAttack != nil && g.RecentAttack()
	if why != "" && sector0Changed && mode == "stop" && attack {
		if err := g.Disks.Write(disk, old[:restoreSize]); err != nil {
			g.push("action=failed disk=%s regions=%s suspicious=true why=%q sha256=%s previous=%s error=%q",
				disk, strings.Join(regions, ","), why, sum, short(old), err.Error())
			return
		}
		g.push("action=restored disk=%s regions=%s suspicious=true why=%q sha256=%s previous=%s",
			disk, strings.Join(regions, ","), why, sum, short(old))
		delete(g.reported, disk)
		return
	}
	if g.reported[disk] != sum {
		g.reported[disk] = sum
		g.push("action=changed disk=%s regions=%s suspicious=%t why=%q sha256=%s previous=%s",
			disk, strings.Join(regions, ","), why != "", why, sum, short(old))
	}
	if why == "" { // a boot loader or partition change: the new normal
		os.WriteFile(path, cur, 0o600)
		delete(g.reported, disk)
	}
}
