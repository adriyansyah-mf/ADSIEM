// Package apicap names what a Windows program is able to do from the APIs it
// imports: process injection, keylogging, credential dumping and the like,
// each with its MITRE ATT&CK technique.
//
// A capability is reported only when every step of a pattern is imported
// (allocate, write and start code in another process, not just one of
// them): single APIs are called by ordinary software every day. Even a full
// pattern shows what a program can do, not what it did, and samples that
// resolve their APIs at run time (GetProcAddress, hashing) import none of
// them, so the result explains a verdict and never makes one.
//
// The table is ADSIEM's own, written from the Windows API documentation and
// MITRE ATT&CK.
package apicap

import (
	"bytes"
	"debug/pe"
	"fmt"
	"strings"
)

// Capability is one pattern a program's imports fully cover.
type Capability struct {
	ID     string   // stable identifier, e.g. "remote-injection"
	Name   string   // what the program can do, for an analyst
	Attack string   // MITRE ATT&CK technique ID
	APIs   []string // the imported names that made the match, one per step
}

// Reason is the capability as a verdict reason.
func (c Capability) Reason() string {
	return fmt.Sprintf("imports for %s (%s): %s", c.Name, c.Attack, strings.Join(c.APIs, ", "))
}

// pattern: every group must have at least one imported API. Names are
// lower case, with the A/W suffix dropped and Nt for Zw (see normalize).
type pattern struct {
	id, name, attack string
	groups           [][]string
}

var (
	allocRemote = []string{"virtualallocex", "virtualalloc2", "ntallocatevirtualmemory", "ntmapviewofsection", "mapviewoffile2"}
	writeRemote = []string{"writeprocessmemory", "ntwritevirtualmemory", "ntmapviewofsection", "mapviewoffile2"}
	runRemote   = []string{"createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
		"queueuserapc", "queueuserapc2", "ntqueueapcthread", "ntqueueapcthreadex"}
	setContext = []string{"setthreadcontext", "wow64setthreadcontext", "ntsetcontextthread"}
	resume     = []string{"resumethread", "ntresumethread"}
	writeMem   = []string{"writeprocessmemory", "ntwritevirtualmemory"}
	listProcs  = []string{"createtoolhelp32snapshot", "enumprocesses", "ntquerysysteminformation"}
)

// patterns in report order. Two patterns with the same id are alternatives:
// the first that matches is reported.
var patterns = []pattern{
	{"remote-injection", "process injection", "T1055", [][]string{allocRemote, writeRemote, runRemote}},
	{"thread-hijacking", "thread execution hijacking", "T1055.003", [][]string{
		{"openthread"}, {"suspendthread", "ntsuspendthread", "wow64suspendthread"}, setContext, resume, writeMem}},
	{"process-hollowing", "process hollowing", "T1055.012", [][]string{
		{"createprocess", "createprocessinternal", "ntcreateuserprocess"},
		{"ntunmapviewofsection"}, writeMem, setContext, resume}},
	{"keylogging", "keylogging", "T1056.001", [][]string{
		{"setwindowshookex"}, {"callnexthookex"},
		{"getkeyboardstate", "getkeynametext", "toascii", "toasciiex", "tounicode", "tounicodeex", "mapvirtualkey", "mapvirtualkeyex"}}},
	{"keylogging", "keylogging", "T1056.001", [][]string{
		{"getasynckeystate"}, {"getforegroundwindow"}, {"getwindowtext"}}},
	{"screen-capture", "screen capture", "T1113", [][]string{
		{"getdesktopwindow"}, {"getdc", "getwindowdc", "getdcex"}, {"bitblt", "stretchblt"},
		{"createcompatiblebitmap"}, {"getdibits"}}},
	{"clipboard-hijack", "clipboard monitoring and replacement", "T1115", [][]string{
		{"getclipboarddata"}, {"setclipboarddata"}, {"addclipboardformatlistener", "setclipboardviewer"}}},
	{"lsass-dump", "process memory dumping (credential theft from LSASS)", "T1003.001", [][]string{
		{"minidumpwritedump"}, {"openprocess", "ntopenprocess"}, listProcs}},
	{"token-theft", "access token theft", "T1134", [][]string{
		{"openprocesstoken", "ntopenprocesstoken", "ntopenprocesstokenex"}, {"duplicatetokenex", "duplicatetoken", "ntduplicatetoken"},
		{"impersonateloggedonuser", "setthreadtoken", "createprocesswithtoken", "createprocessasuser"}}},
	{"anti-debug", "debugger detection and hiding", "T1622", [][]string{
		{"checkremotedebuggerpresent", "ntqueryinformationprocess"}, {"ntsetinformationthread"}}},
	{"download-execute", "download and run a file", "T1105", [][]string{
		{"urldownloadtofile", "urldownloadtocachefile"}, {"shellexecute", "shellexecuteex", "winexec", "createprocess"}}},
	{"file-encryption", "encrypting files across directories", "T1486", [][]string{
		{"cryptacquirecontext", "cryptgenrandom", "bcryptgenrandom", "bcryptopenalgorithmprovider"},
		{"cryptencrypt", "bcryptencrypt"}, {"findfirstfile", "findfirstfileex"}, {"findnextfile"},
		{"movefile", "movefileex", "setfileinformationbyhandle"}}},
	{"service-install", "service creation", "T1543.003", [][]string{
		{"openscmanager"}, {"createservice"}, {"startservice"}}},
	{"process-killing", "finding and terminating other processes", "T1489", [][]string{
		{"createtoolhelp32snapshot"}, {"process32first"}, {"process32next"}, {"terminateprocess", "ntterminateprocess"}}},
	{"driver-load", "kernel driver loading", "T1543.003", [][]string{
		{"rtladjustprivilege", "adjusttokenprivileges"}, {"ntloaddriver"}}},
}

// normalize returns the lookup keys of an imported name: its lower-case
// form (Zw read as Nt) and, for a name ending in A or W, the name without
// that suffix. Both are kept because some names end in "a" by spelling
// (GetRawInputData).
func normalize(name string) []string {
	n := strings.ToLower(name)
	if strings.HasPrefix(n, "zw") {
		n = "nt" + n[2:]
	}
	if l := len(n); l > 1 && (n[l-1] == 'a' || n[l-1] == 'w') {
		return []string{n, n[:l-1]}
	}
	return []string{n}
}

// Match returns the capabilities the imported names fully cover, in table
// order, each once.
func Match(imports []string) []Capability {
	have := map[string]string{} // key -> first imported name with it
	for _, imp := range imports {
		for _, k := range normalize(imp) {
			if _, ok := have[k]; !ok {
				have[k] = imp
			}
		}
	}
	var out []Capability
	seen := map[string]bool{}
	for _, p := range patterns {
		if seen[p.id] {
			continue
		}
		apis := make([]string, 0, len(p.groups))
		for _, g := range p.groups {
			found := ""
			for _, k := range g {
				if imp, ok := have[k]; ok {
					found = imp
					break
				}
			}
			if found == "" {
				apis = nil
				break
			}
			apis = append(apis, found)
		}
		if apis == nil {
			continue
		}
		seen[p.id] = true
		out = append(out, Capability{ID: p.id, Name: p.name, Attack: p.attack, APIs: apis})
	}
	return out
}

// Imports returns the named functions a PE file imports (ordinal and
// delay-load imports are not listed), or nil for anything that is not a
// readable PE.
func Imports(data []byte) (out []string) {
	defer func() {
		if recover() != nil { // malformed headers must not take the caller down
			out = nil
		}
	}()
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer f.Close()
	syms, err := f.ImportedSymbols()
	if err != nil {
		return nil
	}
	for _, s := range syms {
		if fn, _, ok := strings.Cut(s, ":"); ok && fn != "" {
			out = append(out, fn)
		}
	}
	return out
}
