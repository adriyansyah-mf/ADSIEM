package ransomguard

import (
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/siem-platform/agent/internal/linsensor"
)

// Heuristics over one process's file events in a sliding window.
const (
	window = time.Minute

	// extension change: many renames to a new extension, most to the same one
	// (".locked", ".enc", a random suffix).
	minExtRenames = 20
	sameExtShare  = 0.7
	// mass modify: many files written across many directories while
	// originals are deleted or renamed (encrypt a copy, remove the original).
	minWrites      = 200
	minWriteDirs   = 10
	minDestructive = 50
	// in-place modify: many files that existed before are rewritten across
	// several directories, without renames (encrypt each file over itself).
	minInplace     = 50
	minInplaceDirs = 3
	// maxInplaceDirs bounds the directories remembered per process window.
	maxInplaceDirs = 64
	// renames to one new extension that make an in-place hit confirmable
	// without a lost header (fewer than extension_change needs).
	minUniformRenames = 5

	entropySample    = 4096
	encryptedEntropy = 7.2 // bits per byte; compressed media and archives come close
	maxTracked       = 4096
)

// DefaultAllowImages are basenames whose bulk file work is normal.
var DefaultAllowImages = []string{
	"dpkg", "apt", "apt-get", "unattended-upgr", "rpm", "dnf", "yum", "zypper", "pacman", "snapd",
	"packagekitd", "flatpak", "git", "rsync", "restic", "borg", "duplicity", "rclone", "updatedb",
	"mandb", "systemd-tmpfiles", "dockerd", "containerd", "docker", "podman", "buildah",
	// Build tools write and rename hundreds of cache files a minute
	// (measured: go build -a). Interpreters are deliberately not here.
	"go", "cargo", "rustc", "cc1", "cc1plus", "ld", "ld.lld", "collect2", "as", "make", "ninja", "cmake",
	// Windows: installers and servicing, Defender, copy tools, search
	// indexing, build tools. Matched case-insensitively. OneDrive is not
	// here: it is trusted by path and signature (trust.go), not by name.
	"msiexec.exe", "trustedinstaller.exe", "tiworker.exe", "dism.exe", "dismhost.exe", "cleanmgr.exe",
	"msmpeng.exe", "mpcmdrun.exe", "robocopy.exe", "searchindexer.exe", "git.exe",
	"go.exe", "msbuild.exe", "cl.exe", "link.exe", "devenv.exe",
}

// inplaceSkip are path fragments (lower case, forward slashes) where
// programs rewrite many files in place all day: caches, temp, browser and
// mail profiles, the OS and installed programs. In-place writes there do
// not count; ransomware goes for documents and shares. Nor do the writes,
// creates, deletes and renames there count toward mass_modify (skipMass): a
// browser churns hundreds of cache entries a minute across many folders,
// evicting old ones, and brotli/gzip bodies have no header, so they read as
// encrypted (Firefox's cache2 killed the browser and tried to isolate a host).
var inplaceSkip = []string{
	"/appdata/", "/temp/", "/tmp/", "/inetcache/",
	"/windows/", "/program files/", "/program files (x86)/", "/programdata/", "/$recycle.bin/",
	"/var/tmp/", "/var/cache/", "/var/log/", "/.cache/", "/proc/", "/sys/", "/dev/", "/run/",
	"/.mozilla/", "/.thunderbird/", "/.config/google-chrome/", "/.config/chromium/",
	"/.config/microsoft-edge/", "/.config/brave", "/snap/",
}

// skipMass reports whether file events on p are left out of mass_modify:
// the inplaceSkip locations. Unlike skipInplace it does not require user
// data, so a locker walking /var/lib or /opt on a server is still counted.
func skipMass(p string) bool {
	l := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, s := range inplaceSkip {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// userDataRoots (Linux, lower case) are where user and server data lives.
// /usr, /opt (but /opt/data), /var/lib, /etc and the rest belong to programs.
var userDataRoots = []string{"/home/", "/root/", "/srv/", "/var/www/", "/mnt/", "/media/", "/data/", "/opt/data/"}

// systemDrive is the Windows system drive, lower case ("c:").
var systemDrive = func() string {
	if d := os.Getenv("SystemDrive"); d != "" {
		return strings.ToLower(d)
	}
	return "c:"
}()

// skipInplace reports whether in-place writes to p are ignored: anything
// outside user data, and inside it the caches, temp and profiles programs
// rewrite. User data is, on Windows, the profiles under <system drive>\Users
// (not AppData), any other drive (data disks, mapped drives) and UNC shares;
// on Linux userDataRoots. AppData (Local, LocalLow and Roaming) is program
// state, not documents.
func skipInplace(p string) bool {
	l := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, s := range inplaceSkip {
		if strings.Contains(l, s) {
			return true
		}
	}
	return !userData(l)
}

// userData reports whether l (lower case, forward slashes) is a user-data
// location (see skipInplace).
func userData(l string) bool {
	if strings.HasPrefix(l, "//?/unc/") {
		return true
	}
	l = strings.TrimPrefix(l, "//?/")
	if strings.HasPrefix(l, "//") {
		return true // \\server\share
	}
	if len(l) >= 3 && l[1] == ':' && l[2] == '/' {
		return l[:2] != systemDrive || strings.HasPrefix(l[2:], "/users/")
	}
	for _, r := range userDataRoots {
		if strings.HasPrefix(l, r) {
			return true
		}
	}
	return false
}

type procWindow struct {
	start     time.Time
	image     string
	comm      string
	ppid, uid uint32

	extRenames map[string]int // new extension -> count
	renames    int
	written    map[string]bool
	dirs       map[string]bool
	destroyed  int
	targets    []string // recent files to sample for entropy

	created     map[string]bool // files the process created in the window
	inplace     map[string]bool // pre-existing files it wrote
	inplaceDirs map[string]bool
	inTargets   []string // recent in-place writes to sample
	inHeaded    []string // recent in-place writes whose extension promises a header
	inNext      int      // in-place files at which inplace_modify is evaluated next
	fired       bool     // extension_change or mass_modify fired in this window
}

type detector struct {
	// allow: the operator's allow_images, by basename wherever the program
	// lives (their own backup tool). builtin: DefaultAllowImages, honoured
	// only for a program in a system or program location (systemLocation):
	// by name alone, ransomware called robocopy.exe, rsync or go in a temp
	// folder (or a Linux process that renamed its comm to one) skipped every
	// heuristic.
	allow   map[string]bool
	builtin map[string]bool
	ignore func(string) bool // in-place writes not counted (skipInplace)
	// skipMass: file events not counted toward mass_modify (skipMass)
	skipMass func(string) bool
	// trusted images (by path and signature, trust.go) are skipped.
	trusted func(image string) bool
	procs   map[uint32]*procWindow
	// touched: per process, when it first wrote, renamed or created a file
	// and every folder it did that in, across windows (rollback restores
	// those folders from before then).
	touched map[uint32]*touch
}

// touch is what rollback needs of one process: one run of writes by one
// program under one PID.
type touch struct {
	first, last time.Time
	image       string // image (comm without one): another program means a reused PID
	ppid        uint32 // the latest parent seen, for the killed tree's children
	dirs        map[string]bool
}

// maxTouchDirs bounds the folders kept per process (and per stopped tree).
const maxTouchDirs = 1000

// touchIdle: a process that wrote nothing for this long starts a new run.
// Rollback restores from before the run began; a long-running program's
// writes hours earlier (an interpreter, explorer.exe) are the user's work,
// not the attack's.
const touchIdle = 15 * time.Minute

func (d *detector) touch(ev linsensor.FileEvent) {
	if ev.Action != "write" && ev.Action != "create" && ev.Action != "rename" {
		return
	}
	id := ev.Image
	if id == "" {
		id = ev.Comm
	}
	t := d.touched[ev.PID]
	// a reused PID (another program) or a long quiet spell: a new run. The
	// parent is not compared: a dropper exiting reparents its encryptor.
	if t != nil && (t.image != id || ev.Time.Sub(t.last) > touchIdle) {
		t = nil
	}
	if t == nil {
		if len(d.touched) >= maxTracked {
			d.touched = map[uint32]*touch{}
		}
		t = &touch{first: ev.Time, image: id, dirs: map[string]bool{}}
		d.touched[ev.PID] = t
	}
	if ev.Time.After(t.last) {
		t.last = ev.Time
	}
	if ev.Time.Before(t.first) { // sensors can deliver slightly out of order
		t.first = ev.Time
	}
	t.ppid = ev.PPID
	for _, p := range []string{ev.Path, ev.From} {
		if p != "" && len(t.dirs) < maxTouchDirs {
			t.dirs[dir(p)] = true
		}
	}
}

// touchedBy is when pid's current run of writes began and the folders it
// wrote in, its descendants' included (the guard kills the whole tree):
// the earliest start and every folder. A child counts when it wrote during
// or shortly before pid's run, not one an earlier holder of the PID started.
func (d *detector) touchedBy(pid uint32) (time.Time, []string) {
	root := d.touched[pid]
	if root == nil {
		return time.Time{}, nil
	}
	since := root.first
	all := map[string]bool{}
	tree := map[uint32]bool{pid: true}
	add := func(t *touch) {
		if t.first.Before(since) {
			since = t.first
		}
		for k := range t.dirs {
			if len(all) < maxTouchDirs {
				all[k] = true
			}
		}
	}
	add(root)
	for grew := true; grew; {
		grew = false
		for cpid, t := range d.touched {
			if tree[cpid] || !tree[t.ppid] || t.last.Before(root.first.Add(-touchIdle)) {
				continue
			}
			tree[cpid] = true
			if installedApp(t.image) {
				continue // its own children still count, its writes do not
			}
			add(t)
			grew = true
		}
	}
	dirs := make([]string, 0, len(all))
	for k := range all {
		dirs = append(dirs, k)
	}
	sort.Strings(dirs)
	return since, dirs
}

func newDetector(allow []string) *detector {
	d := &detector{allow: map[string]bool{}, builtin: map[string]bool{}, ignore: skipInplace, skipMass: skipMass,
		procs: map[uint32]*procWindow{}, touched: map[uint32]*touch{},
		trusted: func(image string) bool { return trustedSync(image, microsoftSigned) }}
	for _, a := range DefaultAllowImages {
		d.builtin[strings.ToLower(a)] = true
	}
	for _, a := range allow {
		d.allow[strings.ToLower(a)] = true
	}
	return d
}

// allowed: a program whose bulk file work is normal (see detector.allow).
// The comm (a name a Linux process sets itself) counts only for the
// operator's list and only when the image path is unknown.
func (d *detector) allowed(ev linsensor.FileEvent) bool {
	name := strings.ToLower(base(ev.Image))
	if d.allow[name] || (ev.Image == "" && d.allow[strings.ToLower(ev.Comm)]) {
		return true
	}
	return d.builtin[name] && systemLocation(ev.Image)
}

// systemLocation: an image path only administrators write to. Windows: the
// Windows directory, Program Files and Defender's platform folder on the
// system drive; Linux: the OS and package directories.
func systemLocation(image string) bool {
	l := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	if len(l) > 2 && l[1] == ':' {
		for _, p := range []string{"/windows/", "/program files/", "/program files (x86)/",
			"/programdata/microsoft/windows defender/"} {
			if strings.HasPrefix(l, systemDrive+p) {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// installedApp: a program under Program Files (admin-only), e.g. Word as a
// child of a hijacked explorer.exe. Rollback leaves what such a child of a
// stopped process wrote: the user saved it. Windows only; a Linux tree has
// no such long-lived parent of the user's applications.
func installedApp(image string) bool {
	l := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	return strings.HasPrefix(l, systemDrive+"/program files/") || strings.HasPrefix(l, systemDrive+"/program files (x86)/")
}

// finding is a heuristic hit waiting for entropy confirmation.
type finding struct {
	kind    string // extension_change, mass_modify or inplace_modify
	pid     uint32
	ppid    uint32
	uid     uint32
	image   string
	comm    string
	files   int
	ext     string
	targets []string
	// uniformExt: an inplace_modify whose process also renamed files to
	// one new extension; confirmed like the other heuristics.
	uniformExt bool
}

// check samples the finding's files: confirmInplace for in-place writes
// alone, confirm otherwise.
func (f *finding) check() (bool, float64) {
	if f.kind == "inplace_modify" && !f.uniformExt {
		return confirmInplace(f.targets)
	}
	return confirm(f.targets)
}

func ext(p string) string { return strings.ToLower(filepath.Ext(p)) }

// dir is p's directory in Linux and Windows path forms alike.
func dir(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[:i]
	}
	return ""
}

// base is p's file name in Linux and Windows path forms alike.
func base(p string) string { return p[strings.LastIndexAny(p, `/\`)+1:] }

// observe adds one event and returns a finding the first time a process
// crosses a threshold in its window.
func (d *detector) observe(ev linsensor.FileEvent) *finding {
	if d.allowed(ev) || d.trusted(ev.Image) {
		return nil
	}
	w := d.procs[ev.PID]
	if w == nil || ev.Time.Sub(w.start) >= window {
		if len(d.procs) >= maxTracked {
			d.procs = map[uint32]*procWindow{}
		}
		w = &procWindow{start: ev.Time, image: ev.Image, comm: ev.Comm, ppid: ev.PPID, uid: ev.UID,
			extRenames: map[string]int{}, written: map[string]bool{}, dirs: map[string]bool{},
			created: map[string]bool{}, inplace: map[string]bool{}, inplaceDirs: map[string]bool{}, inNext: minInplace}
		d.procs[ev.PID] = w
	}
	switch ev.Action {
	case "rename":
		w.renames++
		if !d.skipMass(ev.Path) {
			w.destroyed++
		}
		if ne := ext(ev.Path); ne != ext(ev.From) && ne != "" && !d.atomicSave(ev) {
			w.extRenames[ne]++
		}
		w.target(ev.Path)
	case "create", "write":
		if !w.written[ev.Path] && len(w.written) < 4*minWrites && !d.skipMass(ev.Path) {
			w.written[ev.Path] = true
			w.dirs[dir(ev.Path)] = true
		}
		if !d.skipMass(ev.Path) {
			w.target(ev.Path) // a cache entry must not be what confirms a hit
		}
		if ev.Action == "create" {
			// Windows: a new file (Kernel-File CreateNewFile). Linux: an
			// open with O_CREAT, which may also truncate an existing file;
			// counted as new so unpacking an archive is not "in place".
			if len(w.created) < 4*minWrites {
				w.created[ev.Path] = true
			}
		} else if !w.created[ev.Path] && !w.inplace[ev.Path] && !d.ignore(ev.Path) {
			// Directories are counted past the file cap: ransomware walks a
			// tree folder by folder, so the first 4*minInplace files can all
			// sit in one or two of them.
			if len(w.inplaceDirs) < maxInplaceDirs {
				w.inplaceDirs[dir(ev.Path)] = true
			}
			if len(w.inplace) < 4*minInplace {
				w.inplace[ev.Path] = true
			}
			w.inTargets = appendRecent(w.inTargets, ev.Path)
			if _, ok := headerOf[ext(ev.Path)]; ok {
				w.inHeaded = appendRecent(w.inHeaded, ev.Path)
			}
		}
	case "delete":
		if !d.skipMass(ev.Path) {
			w.destroyed++
		}
	}

	total, best, bestExt := 0, 0, ""
	for e, n := range w.extRenames {
		total += n
		if n > best {
			best, bestExt = n, e
		}
	}
	f := &finding{pid: ev.PID, ppid: w.ppid, uid: w.uid, image: w.image, comm: w.comm,
		targets: append([]string(nil), w.targets...)}
	// extension_change and mass_modify fire once per window.
	if !w.fired {
		switch {
		case total >= minExtRenames && float64(best) >= sameExtShare*float64(total):
			f.kind, f.files, f.ext = "extension_change", total, bestExt
		case len(w.written) >= minWrites && len(w.dirs) >= minWriteDirs && w.destroyed >= minDestructive:
			f.kind, f.files = "mass_modify", len(w.written)
		}
		if f.kind != "" {
			w.fired = true
			return f
		}
	}
	// inplace_modify is evaluated at every further minInplace files: an
	// unconfirmed hit (or another heuristic's) does not mute the process.
	if len(w.inplace) >= w.inNext && len(w.inplaceDirs) >= minInplaceDirs {
		w.inNext = len(w.inplace) + minInplace
		f.kind, f.files = "inplace_modify", len(w.inplace)
		// Sample files whose extension promises a header first: in a mixed
		// tree the newest writes are often .txt or .csv.
		f.targets = append(append([]string(nil), w.inTargets...), w.inHeaded...)
		if total >= minUniformRenames && float64(best) >= sameExtShare*float64(total) {
			// Files also renamed to one new extension: sample those
			// (the in-place targets may have been renamed away).
			f.uniformExt, f.ext, f.targets = true, bestExt, append([]string(nil), w.targets...)
		}
		return f
	}
	return nil
}

func (w *procWindow) target(p string) { w.targets = appendRecent(w.targets, p) }

// stagingExts are extensions of files written whole and then renamed to
// their real name (an atomic save), not files anyone keeps.
var stagingExts = map[string]bool{
	".tmp": true, ".temp": true, ".part": true, ".partial": true, ".crdownload": true,
	".download": true, ".new": true, ".swp": true, ".journal": true,
}

// atomicSave reports whether a rename finishes an atomic save in program
// state: a staging file renamed to its final name in a location mass_modify
// leaves out (skipMass: caches, temp, profiles, AppData). Firefox's DOM cache
// writes every body as {uuid}.tmp and renames it to {uuid}.final, compressed
// and so high entropy, dozens a minute on a busy site. Such renames do not
// count toward extension_change. Elsewhere they still do: ransomware may
// encrypt to a temporary name and rename it to its own extension.
func (d *detector) atomicSave(ev linsensor.FileEvent) bool {
	return stagingExts[ext(ev.From)] && d.skipMass(ev.Path)
}

// appendRecent keeps the 8 newest paths.
func appendRecent(list []string, p string) []string {
	list = append(list, p)
	if len(list) > 8 {
		list = list[len(list)-8:]
	}
	return list
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	e := 0.0
	for _, c := range counts {
		if c > 0 {
			x := float64(c) / float64(len(b))
			e -= x * math.Log2(x)
		}
	}
	return e
}

// magic is a file format's header at offset.
type magic struct {
	offset int
	head   string
}

// magics are headers of formats that are high entropy on their own
// (compressed office documents, archives, images, media, executables).
// Encryption replaces the header; a program saving such a file keeps it.
var magics = []magic{
	{0, "PK\x03\x04"}, {0, "PK\x05\x06"}, {0, "PK\x07\x08"}, // docx, xlsx, pptx, odt, zip, jar, apk
	{0, "%PDF"}, {0, "\x89PNG"}, {0, "\xFF\xD8\xFF"}, {0, "GIF8"},
	{0, "\xD0\xCF\x11\xE0"}, // doc, xls, ppt, msi (OLE)
	{0, "{\\rtf"}, {0, "7z\xBC\xAF\x27\x1C"}, {0, "Rar!\x1A\x07"},
	{0, "\x1F\x8B"}, {0, "BZh"}, {0, "\xFD7zXZ\x00"}, {0, "\x28\xB5\x2F\xFD"}, {0, "MSCF"}, // gz, bz2, xz, zstd, cab
	{4, "ftyp"},                                                                // mp4, mov, m4a, heic
	{0, "\x1A\x45\xDF\xA3"}, {0, "RIFF"}, {0, "OggS"}, {0, "fLaC"}, {0, "ID3"}, // mkv/webm, avi/wav/webp, ogg, flac, mp3
	{0, "II*\x00"}, {0, "MM\x00*"}, {0, "8BPS"}, // tiff, psd
	{0, "MZ"}, {0, "\x7FELF"}, {0, "SQLite format 3\x00"},
}

// knownMagic reports whether b starts with a known format header.
func knownMagic(b []byte) bool {
	for _, m := range magics {
		if len(b) >= m.offset+len(m.head) && string(b[m.offset:m.offset+len(m.head)]) == m.head {
			return true
		}
	}
	return false
}

// confirm samples the newest target files: most of them must look
// encrypted, that is high entropy and no known format header (a JPEG or a
// DOCX is high entropy too, but starts with its magic). It returns the mean
// entropy of what it read.
func confirm(targets []string) (bool, float64) {
	read, high := 0, 0
	sum := 0.0
	for i := len(targets) - 1; i >= 0 && read < 3; i-- {
		f, err := os.Open(targets[i])
		if err != nil {
			continue
		}
		buf := make([]byte, entropySample)
		n, _ := f.Read(buf)
		f.Close()
		if n < 512 {
			continue
		}
		e := entropy(buf[:n])
		sum += e
		read++
		if e >= encryptedEntropy && !knownMagic(buf[:n]) {
			high++
		}
	}
	if read == 0 {
		return false, 0
	}
	return high*2 > read, sum / float64(read)
}

// headerOf is the header a file of each extension starts with when intact.
// mp3 is left out: a legit one without an ID3 tag has no fixed header.
var headerOf = map[string]string{
	".docx": "PK\x03\x04", ".docm": "PK\x03\x04", ".xlsx": "PK\x03\x04", ".xlsm": "PK\x03\x04",
	".pptx": "PK\x03\x04", ".odt": "PK\x03\x04", ".ods": "PK\x03\x04", ".odp": "PK\x03\x04",
	".zip": "PK", ".jar": "PK\x03\x04", ".epub": "PK\x03\x04",
	".doc": "\xD0\xCF\x11\xE0", ".xls": "\xD0\xCF\x11\xE0", ".ppt": "\xD0\xCF\x11\xE0", ".msg": "\xD0\xCF\x11\xE0",
	".pdf": "%PDF", ".png": "\x89PNG", ".jpg": "\xFF\xD8\xFF", ".jpeg": "\xFF\xD8\xFF", ".gif": "GIF8",
	".rtf": "{\\rtf", ".7z": "7z\xBC\xAF\x27\x1C", ".rar": "Rar!\x1A\x07", ".gz": "\x1F\x8B", ".tgz": "\x1F\x8B",
	".bz2": "BZh", ".xz": "\xFD7zXZ\x00", ".psd": "8BPS", ".mkv": "\x1A\x45\xDF\xA3", ".webm": "\x1A\x45\xDF\xA3",
	".wav": "RIFF", ".avi": "RIFF", ".webp": "RIFF", ".ogg": "OggS", ".flac": "fLaC",
	".exe": "MZ", ".dll": "MZ", ".sqlite": "SQLite format 3\x00",
	".mp4": "\x00ftyp", ".m4a": "\x00ftyp", ".mov": "\x00ftyp", ".heic": "\x00ftyp", // "ftyp" at offset 4
}

// headerGone reports whether a file named p, whose first bytes are b, lost
// the header its extension promises: no known header now, and encrypted-
// looking (entropy e).
func headerGone(p string, b []byte, e float64) bool {
	want, ok := headerOf[ext(p)]
	if !ok || e < encryptedEntropy || knownMagic(b) {
		return false
	}
	if strings.HasPrefix(want, "\x00ftyp") {
		return len(b) < 8 || string(b[4:8]) != "ftyp"
	}
	return !strings.HasPrefix(string(b), want)
}

// confirmInplace is the confirmation of in-place writes alone: at least
// half of the newest files read (up to 3) lost the header their extension
// promises. High entropy without a header is not enough there: game assets,
// packed data and compressed blobs are rewritten in place legitimately.
// Only files whose extension promises a header are counted (up to the 3
// newest); with none of them, the newest of any kind are read (they cannot
// confirm, but give the entropy for the report).
func confirmInplace(targets []string) (bool, float64) {
	read, gone, sum := sampleInplace(targets, true)
	if read == 0 {
		read, gone, sum = sampleInplace(targets, false)
	}
	if read == 0 {
		return false, 0
	}
	return gone*2 >= read, sum / float64(read)
}

func sampleInplace(targets []string, headedOnly bool) (read, gone int, sum float64) {
	seen := map[string]bool{}
	for i := len(targets) - 1; i >= 0 && read < 3; i-- {
		if seen[targets[i]] {
			continue
		}
		seen[targets[i]] = true
		if _, ok := headerOf[ext(targets[i])]; headedOnly && !ok {
			continue
		}
		f, err := os.Open(targets[i])
		if err != nil {
			continue
		}
		buf := make([]byte, entropySample)
		n, _ := f.Read(buf)
		f.Close()
		if n < 512 {
			continue
		}
		e := entropy(buf[:n])
		sum += e
		read++
		if headerGone(targets[i], buf[:n], e) {
			gone++
		}
	}
	return read, gone, sum
}
