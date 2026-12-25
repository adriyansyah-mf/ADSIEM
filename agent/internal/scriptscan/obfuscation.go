package scriptscan

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

// Obfuscation scoring for scripts no YARA rule matched. A rule names what a
// script does; obfuscation hides that, and the hiding itself has a shape:
// code built from character codes or format strings, escape characters
// inside keywords, compressed base64 decoded and run, AMSI or ETW internals
// touched from a script. Each trait adds weight; the score is capped below 1
// and the traits are reported with it. Admin scripts rarely use two of these
// at once, so a script is only reported over ObfuscationThreshold with at
// least two traits, at medium severity: never stopped on this alone.
//
// The weights are hand-set, not trained (no labelled script corpus ships
// with the agent); TestObfuscationSurvey measures them against the scripts
// installed on a machine.

// ObfuscationThreshold: the score from which a script is reported.
const ObfuscationThreshold = 0.6

type trait struct {
	name   string
	weight float64
	test   func(low string, raw []byte) bool
}

var (
	reBase64Run = regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}`)
	// functions that turn numbers into characters ([char]73, Chr(73),
	// String.fromCharCode): \x and \u escapes are left out, data and tests
	// are full of them
	reCharCode = regexp.MustCompile(`(?i)\[char\]\s*\(?\s*(0x[0-9a-f]+|\d+)|\bchrw?\$?\(\s*\d+|fromcharcode\(`)
	// a backtick before a letter where it escapes nothing (`a `b `e `f `n
	// `r `t `u `v are real escapes): Invoke-Obfuscation's tick insertion
	reTick   = regexp.MustCompile("[A-Za-z]`[cdghijklmopqswxyzCDGHIJKLMOPQSWXYZ]")
	reConcat = regexp.MustCompile(`['"]\s*\+\s*['"]`)
	// a chain of four or more quoted pieces of up to 8 characters
	reShortChain  = regexp.MustCompile(`['"][^'"\n]{1,8}['"](?:\s*\+\s*['"][^'"\n]{1,8}['"]){3,}`)
	rePlaceholder = regexp.MustCompile(`(?:\{\d{1,2}\}){3,}`)
	reBxor        = regexp.MustCompile(`(?i)-bxor|\^\s*\w+\.charcodeat|charcodeat\([^)]*\)\s*\^`)
	reDynamicExec = regexp.MustCompile(`(?i)\biex\b|invoke-expression|\[scriptblock\]::create|\beval\s*\(|\bexec\s*\(|new\s+function\s*\(|\.invoke\(\)|&\s*\(\s*\$`)
	// PowerShell and JavaScript reversal; Python's [::-1] is an everyday idiom
	reReverse = regexp.MustCompile(`(?i)\[array\]::reverse|-join\s*\(?\s*\$\w+\[\s*-1\s*\.\.|\.split\(\s*['"]{2}\s*\)\.reverse\(\)`)
)

// reordered: a run of format placeholders that is not in order, as
// "{4}{2}{0}{3}{1}" -f ... rebuilds a keyword; "{0}{1}{2}" is ordinary.
func reordered(raw []byte) int {
	n := 0
	for _, m := range rePlaceholder.FindAll(raw, 50) {
		prev := -1
		for _, p := range bytes.Split(bytes.Trim(m, "{}"), []byte("}{")) {
			v := 0
			for _, c := range p {
				v = v*10 + int(c-'0')
			}
			if v < prev {
				n++
				break
			}
			prev = v
		}
	}
	return n
}

var traits = []trait{
	{"AMSI or ETW internals used from a script", 0.45, func(low string, _ []byte) bool {
		low = joined(low)
		return strings.Contains(low, "amsiutils") || strings.Contains(low, "amsiinitfailed") ||
			strings.Contains(low, "amsiscanbuffer") || strings.Contains(low, "amsicontext") ||
			strings.Contains(low, "etweventwrite") || strings.Contains(low, "etwprovider") && strings.Contains(low, "m_enabled")
	}},
	{"compressed base64 payload", 0.3, func(low string, raw []byte) bool {
		return reBase64Run.Match(raw) && (strings.Contains(low, "deflatestream") || strings.Contains(low, "gzipstream") ||
			strings.Contains(low, "zlib.decompress") || strings.Contains(low, "gzinflate") || strings.Contains(low, "gzip -d") ||
			strings.Contains(low, "decompress"))
	}},
	{"long base64 blob decoded in the script", 0.25, func(low string, raw []byte) bool {
		return reBase64Run.Match(raw) && (strings.Contains(low, "frombase64string") || strings.Contains(low, "atob(") ||
			strings.Contains(low, "b64decode") || strings.Contains(low, "base64 -d") || strings.Contains(low, "base64_decode") ||
			strings.Contains(low, "base64 --decode"))
	}},
	{"code built from character codes", 0.3, func(_ string, raw []byte) bool { return len(reCharCode.FindAllIndex(raw, 21)) > 20 }},
	{"escape characters inside keywords (PowerShell backticks)", 0.3, func(_ string, raw []byte) bool {
		// JavaScript's template literals are backticks too: not in code that
		// is plainly JavaScript (arrow functions, function expressions)
		if bytes.Count(raw, []byte("=>"))+bytes.Count(raw, []byte("function(")) > 5 {
			return false
		}
		return len(reTick.FindAllIndex(raw, 5)) > 4
	}},
	{"strings split into short concatenated pieces", 0.2, func(_ string, raw []byte) bool { return len(reShortChain.FindAllIndex(raw, 3)) > 2 }},
	{"format-string reordering", 0.25, func(_ string, raw []byte) bool { return reordered(raw) > 0 }},
	{"XOR decoding", 0.2, func(_ string, raw []byte) bool { return len(reBxor.FindAllIndex(raw, 3)) > 2 }},
	{"reversed strings", 0.15, func(_ string, raw []byte) bool { return reReverse.Match(raw) }},
	{"dense high-entropy text", 0.2, func(_ string, raw []byte) bool { return denseText(raw) }},
	{"a line over 5000 characters", 0.1, func(_ string, raw []byte) bool { return longestLine(raw) > 5000 }},
	// counted only next to another trait: plain scripts call iex too
	{"dynamic execution", 0.15, func(low string, raw []byte) bool { return reDynamicExec.Match(raw) }},
}

// joined undoes the cheapest hiding of a keyword before it is searched:
// 'Amsi'+'Utils' and A`msi`Utils both read amsiutils.
func joined(low string) string {
	return strings.ReplaceAll(reConcat.ReplaceAllString(low, ""), "`", "")
}

// stripSignature cuts a PowerShell Authenticode block ("# SIG # Begin
// signature block"): base64, but a signature, not a payload.
func stripSignature(b []byte) []byte {
	if i := bytes.Index(b, []byte("# SIG # Begin signature block")); i >= 0 {
		return b[:i]
	}
	return b
}

// ObfuscationScore returns the score of a script and the traits found.
func ObfuscationScore(content []byte) (float64, []string) {
	raw := stripSignature(content)
	if len(raw) < 64 {
		return 0, nil
	}
	low := strings.ToLower(string(raw))
	score := 0.0
	var reasons []string
	dynamic := 0.0
	for _, t := range traits {
		if !t.test(low, raw) {
			continue
		}
		if t.name == "dynamic execution" {
			dynamic = t.weight
			continue
		}
		score += t.weight
		reasons = append(reasons, t.name)
	}
	if len(reasons) > 0 && dynamic > 0 {
		score += dynamic
		reasons = append(reasons, "dynamic execution")
	}
	return math.Min(score, 0.99), reasons
}

// denseText: long text with almost no whitespace and a byte entropy near
// that of base64 or packed code.
func denseText(b []byte) bool {
	if len(b) < 2000 {
		return false
	}
	var hist [256]int
	ws := 0
	for _, c := range b {
		hist[c]++
		if c == ' ' || c == '\n' || c == '\t' || c == '\r' {
			ws++
		}
	}
	if float64(ws)/float64(len(b)) > 0.03 {
		return false
	}
	h := 0.0
	for _, n := range hist {
		if n > 0 {
			p := float64(n) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h > 5.2
}

func longestLine(b []byte) int {
	best, cur := 0, 0
	for _, c := range b {
		if c == '\n' {
			cur = 0
			continue
		}
		cur++
		if cur > best {
			best = cur
		}
	}
	return best
}
