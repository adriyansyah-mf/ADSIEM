//go:build windows && amd64

package memscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	listModules32 = 0x01 // LIST_MODULES_32BIT
	listModules64 = 0x02 // LIST_MODULES_64BIT

	// stompRun: a stretch of at least this many changed bytes in a module's
	// code is code written over it; hooks are a few bytes each.
	stompRun = 256
	// stompSectionMax bounds the code read per module section.
	stompSectionMax = 8 << 20
	// stompRecheck: a module already checked in a process is checked again
	// after this long.
	stompRecheck = 10 * time.Minute
	// stompBudget bounds the module code read per sweep.
	stompBudget = 128 << 20
)

type module struct {
	base uintptr
	path string
}

// modules lists pid's modules of one bitness (LIST_MODULES_32BIT for a
// WOW64 process's own DLLs).
func modules(h windows.Handle, filter uint32) []module {
	mods := make([]windows.Handle, 1024)
	var need uint32
	for {
		if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need,
			filter); err != nil {
			return nil
		}
		n := int(need / uint32(unsafe.Sizeof(mods[0])))
		if n <= len(mods) || len(mods) >= maxModules {
			mods = mods[:min(n, len(mods))]
			break
		}
		mods = make([]windows.Handle, n)
	}
	out := make([]module, 0, len(mods))
	name := make([]uint16, windows.MAX_LONG_PATH)
	for _, m := range mods {
		if err := windows.GetModuleFileNameEx(h, m, &name[0], uint32(len(name))); err != nil {
			continue
		}
		p := windows.UTF16ToString(name)
		if filter == listModules32 {
			p = wow64Path(p)
		}
		out = append(out, module{base: uintptr(m), path: p})
	}
	return out
}

// images caches parsed disk images by path, size and modification time,
// within one sweep: the same DLLs load in every script host. An image holds
// its whole file, so the cache is bounded in bytes and dropped after each
// sweep (dropImages).
var images struct {
	sync.Mutex
	m     map[string]*diskImage
	bytes int64
}

// imageCacheMax bounds the bytes the image cache holds.
var imageCacheMax int64 = 64 << 20

func dropImages() {
	images.Lock()
	images.m, images.bytes = nil, 0
	images.Unlock()
}

func cachedImageBytes() int64 {
	images.Lock()
	defer images.Unlock()
	return images.bytes
}

func imageOf(path string) *diskImage {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 256<<20 {
		return nil
	}
	key := fmt.Sprintf("%s|%d|%d", strings.ToLower(path), st.Size(), st.ModTime().UnixNano())
	images.Lock()
	if img, ok := images.m[key]; ok {
		images.Unlock()
		return img
	}
	images.Unlock()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	img, err := parseImage(b)
	if err != nil {
		return nil
	}
	size := int64(len(b))
	if size > imageCacheMax {
		return img // checked, not kept
	}
	images.Lock()
	if images.m == nil || images.bytes+size > imageCacheMax {
		images.m, images.bytes = map[string]*diskImage{}, 0
	}
	if _, ok := images.m[key]; !ok {
		images.m[key] = img
		images.bytes += size
	}
	images.Unlock()
	return img
}

func readMem(h windows.Handle, addr uintptr, n int) []byte {
	b := make([]byte, n)
	var got uintptr
	if windows.ReadProcessMemory(h, addr, &b[0], uintptr(n), &got) != nil || got == 0 {
		return nil
	}
	return b[:got]
}

// sameBuild: the module in memory is the file on disk (its header's
// timestamp and image size match); a DLL updated on disk after the process
// loaded it is a different build, not tampering.
func sameBuild(h windows.Handle, base uintptr, img *diskImage) bool {
	hdr := readMem(h, base, 4096)
	if len(hdr) < 0x200 {
		return false
	}
	mem, err := parseImage(hdr)
	if err != nil {
		return false
	}
	return mem.timeDateStamp == img.timeDateStamp && mem.sizeOfImage == img.sizeOfImage
}

// checkWow64 is the AMSI/ETW patch check in a 32-bit process: the reference
// is the SysWOW64 DLL on disk, relocated to where the process loaded it.
func checkWow64(h windows.Handle, pid int, image, trigger string) []TamperEvent {
	byName := map[string]module{}
	for _, m := range modules(h, listModules32) {
		byName[strings.ToLower(filepath.Base(m.path))] = m
	}
	var out []TamperEvent
	for _, f := range TamperTargets {
		m, ok := byName[strings.ToLower(f.Module)]
		if !ok {
			continue
		}
		img := imageOf(m.path)
		if img == nil || img.is64 || !sameBuild(h, m.base, img) {
			continue
		}
		rva, ok := img.exports[f.Name]
		if !ok {
			continue
		}
		want := img.bytesAt(rva, compareLen, uint64(m.base))
		got := readMem(h, m.base+uintptr(rva), compareLen)
		if got == nil {
			continue
		}
		if shape := ClassifyPatch(got, want); shape != "" {
			out = append(out, TamperEvent{Kind: patchKind(f.Module), Shape: shape, PID: pid, Image: image,
				Function: f.Module + "!" + f.Name + " (32-bit)", Got: got, Want: want, Trigger: trigger})
		}
	}
	return out
}

// stomper remembers what it checked, per process and module.
type stomper struct {
	mu      sync.Mutex
	checked map[string]time.Time // pid|base -> when
}

func (s *stomper) due(pid int, base uintptr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checked == nil || len(s.checked) > 200000 {
		s.checked = map[string]time.Time{}
	}
	k := fmt.Sprintf("%d|%x", pid, base)
	if t, ok := s.checked[k]; ok && time.Since(t) < stompRecheck {
		return false
	}
	s.checked[k] = time.Now()
	return true
}

// checkStomping compares the code sections of pid's modules with their
// files; budget is what is left to read this sweep (updated).
func (s *stomper) checkStomping(pid int, image, trigger string, budget *int) []TamperEvent {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	filter := uint32(listModules64)
	if !native64(h) {
		filter = listModules32
	}
	var out []TamperEvent
	for _, m := range modules(h, filter) {
		if *budget <= 0 {
			break
		}
		if l := strings.ToLower(m.path); strings.Contains(l, `\assembly\nativeimages_`) || strings.Contains(l, `\microsoft.net\`) {
			continue // .NET native images: large, and not where payloads hide
		}
		if !s.due(pid, m.base) {
			continue
		}
		img := imageOf(m.path)
		if img == nil || !sameBuild(h, m.base, img) {
			continue
		}
		for _, sec := range img.execSections() {
			size := sec.vsize
			if size == 0 || size > stompSectionMax {
				size = min(sec.rawSize, stompSectionMax)
			}
			if size == 0 {
				continue
			}
			*budget -= int(size)
			got := readMem(h, m.base+uintptr(sec.va), int(size))
			if len(got) == 0 {
				continue
			}
			want := img.bytesAt(sec.va, uint32(len(got)), uint64(m.base))
			run, total := diffRun(got, want)
			if run >= stompRun {
				out = append(out, TamperEvent{Kind: "module_stomping", PID: pid, Image: image, Function: m.path,
					Detail: fmt.Sprintf("code section at +0x%x: %d bytes differ, %d in one stretch", sec.va, total, run),
					Trigger: trigger})
				break
			}
		}
	}
	return out
}
var stomp stomper

// wow64Path: a 32-bit module's name comes back under System32 (the WOW64
// file system redirection's view); the file is SysWOW64's.
func wow64Path(p string) string {
	l := strings.ToLower(p)
	sys := strings.ToLower(filepath.Join(os.Getenv("SystemRoot"), "System32")) + `\`
	if strings.HasPrefix(l, sys) {
		return filepath.Join(os.Getenv("SystemRoot"), "SysWOW64", p[len(sys):])
	}
	return p
}
