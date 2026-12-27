package persist

import (
	"regexp"
	"strings"
)

// Expand resolves %VAR% in a Windows command (ExpandEnvironmentStrings on
// Windows; unchanged elsewhere).
var Expand = func(s string) string { return s }

// Why an entry is suspicious (the reasons field).
const (
	ReasonScriptHost    = "script_host" // powershell, wscript, cscript, mshta
	ReasonShell         = "shell"       // cmd /c
	ReasonLOLBin        = "lolbin"      // certutil, bitsadmin, rundll32/regsvr32 on a user file or URL
	ReasonEncoded       = "encoded"     // -EncodedCommand, FromBase64String, base64 -d
	ReasonRemote        = "remote"      // a URL or a network share
	ReasonUserScript    = "script_in_user_folder"
	ReasonUnsigned      = "unsigned_in_user_folder"
	ReasonAccessibility = "accessibility_hijack" // a debugger on sethc, utilman, osk, ...
	ReasonDownloadExec  = "download_exec"        // curl ... | sh
	ReasonReverseShell  = "reverse_shell"        // /dev/tcp, nc -e, bash -i, socat exec
	ReasonTempExec      = "temp_dir"             // runs something from /tmp, /var/tmp, /dev/shm
	ReasonMiner         = "miner"
	ReasonPreload       = "preload_outside_libdirs"
)

type reasons []string

func (r *reasons) add(s string) {
	for _, x := range *r {
		if x == s {
			return
		}
	}
	*r = append(*r, s)
}

var programExts = []string{".exe", ".com", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
	".hta", ".ps1", ".scr", ".pif", ".dll", ".cpl", ".msi", ".lnk"}

var scriptExts = map[string]bool{".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".js": true,
	".jse": true, ".wsf": true, ".wsh": true, ".hta": true, ".ps1": true, ".psm1": true}

// ProgramOf splits a Windows command line into the program it starts and
// the rest. An unquoted path with spaces ends at the first known program
// extension (C:\Program Files\x\y.exe -a).
func ProgramOf(cmd string) (prog, args string) {
	c := strings.TrimSpace(cmd)
	if strings.HasPrefix(c, `"`) {
		if i := strings.Index(c[1:], `"`); i >= 0 {
			return c[1 : 1+i], strings.TrimSpace(c[2+i:])
		}
		return c[1:], ""
	}
	lc := strings.ToLower(c)
	first := c
	if i := strings.IndexAny(c, " \t"); i >= 0 {
		first = c[:i]
	}
	if !strings.Contains(first, `\`) {
		lc = "" // a bare name (powershell -enc ...): no path with spaces to find
	}
	for i := 0; i <= len(lc); i++ {
		if i < len(c) && c[i] != ' ' && c[i] != '\t' && c[i] != ',' {
			continue
		}
		for _, ext := range programExts {
			if strings.HasSuffix(lc[:i], ext) {
				return c[:i], strings.TrimSpace(c[i:])
			}
		}
	}
	if i := strings.IndexAny(c, " \t"); i >= 0 {
		return c[:i], strings.TrimSpace(c[i:])
	}
	return c, ""
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func extOf(p string) string {
	b := baseName(p)
	if i := strings.LastIndexByte(b, '.'); i >= 0 {
		return strings.ToLower(b[i:])
	}
	return ""
}

// userWritable: folders a standard user (or any process of theirs) can
// write to on Windows.
func userWritable(p string) bool {
	l := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if strings.HasPrefix(l, `\\`) {
		return true
	}
	for _, d := range []string{`\users\`, `\programdata\`, `\windows\temp\`, `\$recycle.bin\`, `\perflogs\`,
		`\windows\tasks\`, `\windows\tracing\`} {
		if strings.Contains(l, d) {
			return true
		}
	}
	return false
}

func remote(lc string) bool {
	for _, s := range []string{"http://", "https://", "ftp://", "@ssl\\", "\\\\webdav", "\\davwwwroot\\"} {
		if strings.Contains(lc, s) {
			return true
		}
	}
	return false
}

var (
	scriptHosts = map[string]bool{"powershell": true, "pwsh": true, "wscript": true, "cscript": true, "mshta": true,
		"powershell_ise": true}
	// always suspicious as what a persistence entry starts
	lolbins = map[string]bool{"certutil": true, "bitsadmin": true, "curl": true, "wmic": true, "forfiles": true,
		"msxsl": true, "conhost": true}
	// suspicious when they load something from a user folder or the network
	loaders = map[string]bool{"rundll32": true, "regsvr32": true, "msiexec": true, "odbcconf": true,
		"installutil": true, "regasm": true, "regsvcs": true, "msbuild": true, "cmstp": true, "control": true}
	encodedRe = regexp.MustCompile(`(?i)(\s[-/](e|ec|en|enc|enco|encodedcommand)\s)|frombase64string`)
)

func stem(base string) string {
	b := strings.ToLower(base)
	for _, ext := range []string{".exe", ".com"} {
		b = strings.TrimSuffix(b, ext)
	}
	return b
}

// AssessCommand judges what a Windows persistence entry runs. unsigned
// reports a file that exists and carries no valid signature (nil: never).
func AssessCommand(cmd string, unsigned func(string) bool) []string {
	var r reasons
	full := Expand(strings.TrimSpace(cmd))
	lc := strings.ToLower(full)
	prog, args := ProgramOf(full)
	largs := strings.ToLower(args)
	s := stem(baseName(prog))
	switch {
	case scriptHosts[s]:
		r.add(ReasonScriptHost)
	case s == "cmd" && (strings.Contains(largs, "/c") || strings.Contains(largs, "/k")):
		r.add(ReasonShell)
	case lolbins[s]:
		r.add(ReasonLOLBin)
	case loaders[s] && (userWritable(args) || remote(largs) || strings.Contains(largs, "javascript:") ||
		strings.Contains(largs, "/i:")):
		r.add(ReasonLOLBin)
	}
	if encodedRe.MatchString(" " + lc + " ") {
		r.add(ReasonEncoded)
	}
	if remote(lc) || strings.HasPrefix(prog, `\\`) {
		r.add(ReasonRemote)
	}
	if userWritable(prog) {
		if scriptExts[extOf(prog)] {
			r.add(ReasonUserScript)
		} else if unsigned != nil && unsigned(prog) {
			r.add(ReasonUnsigned)
		}
	}
	return r
}

// AssessFile judges a file dropped where Windows starts it as it is (the
// startup folder): a script, or an unsigned program.
func AssessFile(path string, unsigned func(string) bool) []string {
	var r reasons
	switch ext := extOf(path); {
	case scriptExts[ext]:
		r.add(ReasonUserScript)
	case ext == ".exe" || ext == ".scr" || ext == ".pif" || ext == ".com":
		if unsigned != nil && unsigned(path) {
			r.add(ReasonUnsigned)
		}
	}
	return r
}

var accessibility = map[string]bool{"sethc.exe": true, "utilman.exe": true, "osk.exe": true, "narrator.exe": true,
	"magnify.exe": true, "displayswitch.exe": true, "atbroker.exe": true}

// ─── Linux ───────────────────────────────────────────────────────────

var (
	downloadExecRe = regexp.MustCompile(`(?i)\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(\S*/)?(ba|da|z|k|c)?sh\b|` +
		`\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(\S*/)?(python[0-9.]*|perl|ruby|php)\b|` +
		`\b(ba|z)?sh\s+-c\s+["']?\$\(\s*(curl|wget)\b|` +
		`\b(ba|z)?sh\s+<\(\s*(curl|wget)\b`)
	reverseShellRe = regexp.MustCompile(`(?i)/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b[^|;&]*\s-[a-z]*[ec]\s|` +
		`\b(ba|z)?sh\s+-i\b|\bsocat\b.*\bexec:|\bmkfifo\b|` +
		`\b(python[0-9.]*|perl|ruby|php)\b.*\b(socket|fsockopen|TCPSocket)\b`)
	encodedLinuxRe = regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode|-D)\b|\bopenssl\s+(enc\s+)?-?base64\s+-d\b|` +
		`\bxxd\s+-r\b`)
	// The XMRig markers are kept reversed (see revStr) so the agent binary
	// does not carry what its own YARA pack matches on.
	minerRe   = regexp.MustCompile(`(?i)\b` + revStr("girmx") + `\b|` + revStr("mutarts") + `\+(tcp|ssl)://|--` + revStr("etanod") + `-level|\bkdevtmpfsi\b|\bkinsing\b`)
	libDirsRe = regexp.MustCompile(`^(/usr)?/lib(64|32|x32)?/|^/usr/local/lib(64)?/`)
)

// revStr returns s reversed.
func revStr(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// AssessLine judges one line added to a Linux persistence file.
func AssessLine(mechanism, line string) []string {
	l := strings.TrimSpace(line)
	if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
		return nil
	}
	var r reasons
	if mechanism == "ld_preload" {
		for _, f := range strings.FieldsFunc(l, func(c rune) bool { return c == ' ' || c == ':' || c == '\t' }) {
			if !libDirsRe.MatchString(f) {
				r.add(ReasonPreload)
			}
		}
		return r
	}
	if downloadExecRe.MatchString(l) {
		r.add(ReasonDownloadExec)
	}
	if reverseShellRe.MatchString(l) {
		r.add(ReasonReverseShell)
	}
	if encodedLinuxRe.MatchString(l) {
		r.add(ReasonEncoded)
	}
	if minerRe.MatchString(l) {
		r.add(ReasonMiner)
	}
	if tempExec(mechanism, l) {
		r.add(ReasonTempExec)
	}
	return r
}

var (
	cronSchedRe = regexp.MustCompile(`^(@[a-z]+|(\S+\s+){4}\S+)\s+`)
	userRe      = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*$`)
	segSplitRe  = regexp.MustCompile("[;|&\x60]|\\$\\(")
	execKeyRe   = regexp.MustCompile(`^(Exec[A-Za-z]*|RUN(\{[a-z]+\})?|PROGRAM)\+?=`)
	// what may stand before the program in a command
	wrappers = map[string]bool{"nohup": true, "exec": true, "setsid": true, "sudo": true, "env": true, "nice": true,
		"timeout": true, "sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "busybox": true,
		"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "php": true, "node": true,
		"source": true, ".": true, "eval": true, "/bin/sh": true, "/bin/bash": true, "/usr/bin/env": true,
		"/usr/bin/python3": true, "/usr/bin/perl": true, "/usr/bin/nohup": true}
)

func isTemp(p string) bool {
	p = strings.Trim(p, `'"()`)
	p = strings.TrimLeft(p, "-@+!:")
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/dev/shm/")
}

// tempExec: the line runs a program from /tmp, /var/tmp or /dev/shm (not
// merely names one: find /tmp -delete, PIDFile=/tmp/x.pid).
func tempExec(mechanism, line string) bool {
	if mechanism == "cron" {
		if m := cronSchedRe.FindString(line); m != "" {
			line = line[len(m):]
			// /etc/crontab and cron.d name the user first
			if f := strings.Fields(line); len(f) > 1 && userRe.MatchString(f[0]) && !wrappers[f[0]] {
				line = strings.TrimSpace(line[len(f[0]):])
			}
		}
	}
	for _, seg := range segSplitRe.Split(line, -1) {
		f := strings.Fields(seg)
		if len(f) >= 2 && f[0] == "chmod" {
			for _, a := range f[1:] {
				if isTemp(a) {
					return true
				}
			}
			continue
		}
		for _, tok := range f {
			t := strings.Trim(tok, `'"(`)
			if m := execKeyRe.FindString(t); m != "" {
				if isTemp(strings.TrimSpace(t[len(m):])) {
					return true
				}
				break
			}
			if wrappers[t] || strings.HasPrefix(t, "-") || strings.Contains(t, "=") || isNumber(t) {
				continue
			}
			if isTemp(t) {
				return true
			}
			break
		}
	}
	return false
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && c != 's' && c != 'm' {
			return false
		}
	}
	return true
}
