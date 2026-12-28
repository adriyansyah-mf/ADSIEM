// Package mlscan is the static machine-learning check of files the on-access
// scanner reads (yarascan OnData): Windows PE files get the EMBER-trained
// model's score (internal/mlscore), ELF files the heuristic score. A file
// over the malicious threshold is reported and, when the group policy says
// block, quarantined; one over the suspicious threshold is only reported.
// It runs the same on Linux and Windows: either kind of file can land on
// either system (a web upload, a share, a Downloads folder).
package mlscan

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/siem-platform/agent/internal/apicap"
	"github.com/siem-platform/agent/internal/filetrust"
	"github.com/siem-platform/agent/internal/mlscore"
)

// LogType of the lines (decoders/ml_detection.yaml).
const LogType = "ml_detection"

// Modes from the group policy (ml_action).
const (
	ModeOff    = "off"
	ModeDetect = "detect"
	ModeBlock  = "block"
)

// ELF thresholds of the heuristic score (mlscore.ScoreELF): malicious takes
// at least two strong traits (a mining pool URL and the miner's name, or
// UPX packing with no section headers and packed content).
const (
	ELFMalicious  = 0.7
	ELFSuspicious = 0.45
)

// ELF model thresholds for a file in a staging directory (stagingDirs). The
// model's own thresholds sit where 1% / 0.1% of all benign ELF files score
// higher, but packaged software does not live in /tmp: a dropped miner there
// (otakunesia, 2026-11-11: /var/tmp/.7625e6d2e, model 0.98) ran for two days
// as "clean". Of 8,542 ELF files on a Kali host (security tools included) 6
// scored 0.95 or more, none of them in a staging directory; a go test binary
// in /tmp scored 0.82.
const (
	ELFStagingMalicious  = 0.95
	ELFStagingSuspicious = 0.90
)

// stagingDirs are where droppers write payloads: world-writable temp
// directories. systemd PrivateTmp directories are below them on the host
// (/var/tmp/systemd-private-.../tmp).
var stagingDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

func isELF(b []byte) bool { return len(b) >= 4 && string(b[:4]) == "\x7fELF" }

func inStaging(path string) bool {
	for _, d := range stagingDirs {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// Verdict is the score of one file.
type Verdict struct {
	Kind      string // pe, elf or html
	Engine    string // ember2024_lgbm / ember_lgbm (PE), ember2024_elf_lgbm or elf_heuristic (ELF), html_lgbm
	Level     string // malicious, suspicious or clean
	Score     float64
	Threshold float64 // the one Level crossed (malicious or suspicious)
	Reasons   []string
	// Certain: malicious and sure enough to quarantine on this verdict
	// alone (policy ml_action block). A model's score must also be over its
	// FPR001 threshold when it has one: automatic action wants a far lower
	// false-positive rate than a report (Kaspersky, "Machine Learning for
	// Malware Detection", 2021). The ELF heuristics and the staging
	// thresholds are always certain.
	Certain bool
}

// explain adds what a flagged PE's imports let it do (internal/apicap) to
// its reasons, so an analyst sees why the file may matter. It never changes
// the level or the score: imports show capability, not behaviour.
func explain(v *Verdict, imports []string) {
	if v.Level == "clean" {
		return
	}
	for _, c := range apicap.Match(imports) {
		v.Reasons = append(v.Reasons, c.Reason())
	}
}

var levelRank = map[string]int{"clean": 0, "suspicious": 1, "malicious": 2}

func byThresholds(m *mlscore.Model, score float64) (level string, threshold float64, certain bool) {
	// the thresholds are where 0.1% / 1% (0.01% for certain) of the benign
	// test files score higher (ml/v3/train.py)
	switch {
	case score > m.Thresholds.FPR01:
		return "malicious", m.Thresholds.FPR01, m.Thresholds.FPR001 <= 0 || score > m.Thresholds.FPR001
	case score > m.Thresholds.FPR1:
		return "suspicious", m.Thresholds.FPR1, false
	}
	return "clean", 0, false
}

// Classify scores data with the PE model (files starting "MZ"), the HTML
// model (pages, mlscore.LooksHTML) or, for ELF files, the ELF model and the
// heuristics (the higher level wins; the heuristic reasons are kept). ok is
// false for anything else, or a PE a format-1 model cannot read. elf may be
// nil.
func Classify(m, elf *mlscore.Model, data []byte) (v Verdict, ok bool) {
	return ClassifyAt(m, elf, data, "")
}

// ClassifyAt is Classify for a file at path: an ELF file in a staging
// directory is held to the stricter ELFStaging thresholds of the ELF model.
func ClassifyAt(m, elf *mlscore.Model, data []byte, path string) (v Verdict, ok bool) {
	// malware ships malformed headers on purpose: a parser panic must not
	// take the agent down
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("mlscan: file not scored", "panic", r)
			v, ok = Verdict{}, false
		}
	}()
	if m != nil && len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		score, scored := m.ScoreFile(data)
		if !scored {
			return Verdict{}, false
		}
		v := Verdict{Kind: "pe", Engine: "ember_lgbm", Score: score}
		if m.Format == 2 {
			v.Engine = "ember2024_lgbm"
		}
		v.Level, v.Threshold, v.Certain = byThresholds(m, score)
		if v.Level != "clean" {
			explain(&v, apicap.Imports(data))
		}
		return v, true
	}
	// HTML pages (phishing kits, redirectors, HTML smuggling): the HTML
	// model, by content or by name (.html, .htm, .hta, .svg)
	if !isELF(data) && mlscore.LooksHTML(data, path) {
		h, err := mlscore.DefaultHTML()
		if err != nil {
			return Verdict{}, false
		}
		score, _ := h.ScoreFile(data)
		v := Verdict{Kind: "html", Engine: "html_lgbm", Score: score}
		v.Level, v.Threshold, v.Certain = byThresholds(h, score)
		// Without its own 0.01% threshold the HTML model's verdict is
		// reported, never quarantined on its own: a format-1 PE model may
		// still quarantine over 0.1%, but 140 Next.js build pages scored
		// just over it (2026-12-28).
		v.Certain = v.Certain && h.Thresholds.FPR001 > 0
		// A page with no form, redirect, decoding, download or request can
		// neither phish, redirect nor smuggle: it is clean whatever its
		// layout scores (mlscore.HTMLActions).
		if v.Level != "clean" && len(mlscore.HTMLActions(data)) == 0 {
			v.Level, v.Threshold, v.Certain = "clean", 0, false
		}
		return v, true
	}
	score, reasons, ok := mlscore.ScoreELF(data)
	if !ok {
		return Verdict{}, false
	}
	v = Verdict{Kind: "elf", Engine: "elf_heuristic", Score: score, Reasons: reasons}
	switch {
	case score >= ELFMalicious:
		v.Level, v.Threshold, v.Certain = "malicious", ELFMalicious, true
	case score >= ELFSuspicious:
		v.Level, v.Threshold = "suspicious", ELFSuspicious
	default:
		v.Level = "clean"
	}
	if elf != nil {
		if s, scored := elf.ScoreFile(data); scored {
			if level, th, certain := byThresholds(elf, s); levelRank[level] >= levelRank[v.Level] {
				// at the same level the heuristics' certainty stays
				v.Certain = certain || (level == v.Level && v.Certain)
				v.Engine, v.Score, v.Level, v.Threshold = "ember2024_elf_lgbm", s, level, th
			}
			if inStaging(path) {
				level, th := "clean", 0.0
				switch {
				case s >= ELFStagingMalicious:
					level, th = "malicious", ELFStagingMalicious
				case s >= ELFStagingSuspicious:
					level, th = "suspicious", ELFStagingSuspicious
				}
				if levelRank[level] > levelRank[v.Level] || (level == "malicious" && !v.Certain) {
					v.Engine, v.Score, v.Level, v.Threshold = "ember2024_elf_lgbm", s, level, th
					v.Certain = level == "malicious"
					v.Reasons = append(v.Reasons, "ELF in a temp directory")
				}
			}
		}
	}
	return v, true
}

// Weigh adjusts a PE verdict for what the model cannot see: whether the OS
// verified the file's signature, and whether it was downloaded from the
// internet. The model leaves Authenticode out (static-ml.md, Features), and
// its false positives on known-good software are mostly signed installer
// stubs and plug-ins, while dropped payloads are unsigned and carry a Mark
// of the Web.
//
//   - verified (embedded or catalog): one level down, never certain. Stolen
//     and fraudulently bought certificates exist, so a signed file that
//     scores malicious is still reported, as suspicious.
//   - invalid (changed after signing, or a distrusted certificate):
//     suspicious goes up to malicious, not certain.
//   - unsigned and downloaded from the internet: suspicious goes up to
//     malicious, not certain.
//
// Nothing goes from clean to flagged, and nothing becomes certain here: the
// quarantine bar stays the model's own 0.01% threshold.
func Weigh(v Verdict, in filetrust.Info) Verdict {
	if v.Kind != "pe" || !in.PE || v.Level == "clean" {
		return v
	}
	v.Reasons = append([]string(nil), v.Reasons...)
	switch {
	case in.Trusted():
		who := in.Publisher
		if who == "" {
			who = "a Windows catalog"
		}
		if v.Level == "malicious" {
			v.Level = "suspicious"
		} else {
			v.Level = "clean"
		}
		v.Certain = false
		v.Reasons = append(v.Reasons, "signed by "+who+", signature verified: one level down")
	case in.Status == filetrust.StatusInvalid && v.Level == "suspicious":
		v.Level = "malicious"
		v.Reasons = append(v.Reasons, "signature does not match the file or its certificate is distrusted: one level up")
	case in.Status == filetrust.StatusUnsigned && in.FromInternet() && v.Level == "suspicious":
		v.Level = "malicious"
		v.Reasons = append(v.Reasons, "unsigned and downloaded from the internet: one level up")
	}
	return v
}

// Rare is the fleet's say, the way cloud protection blocks a file at first
// sight: an unsigned PE that already scores malicious (after Weigh) but under
// the model's own quarantine bar becomes certain when it ran on at most one
// host of the agent's group (this one). A file the fleet knows, a signed
// one, an unknown answer (ok false) and a merely suspicious file stay as
// they are.
func Rare(v Verdict, in filetrust.Info, hosts int, ok bool) Verdict {
	if v.Kind != "pe" || v.Level != "malicious" || v.Certain || !ok || hosts > 1 ||
		!in.PE || in.Status != filetrust.StatusUnsigned {
		return v
	}
	v.Reasons = append(append([]string(nil), v.Reasons...),
		fmt.Sprintf("unsigned and run on no other host of the fleet (%d host): certain enough to quarantine", hosts))
	v.Certain = true
	return v
}

// Event is one file over a threshold.
type Event struct {
	Verdict
	// Trust: signature and origin of the file (empty for files that did not
	// go through a Trust lookup).
	Trust  filetrust.Info
	Action string // detected or quarantined
	SHA256 string
	Path   string
	Size   int64
	Error  string
	// Trigger: on_access, or the scan that found it (quick_scan, full_scan,
	// custom_scan).
	Trigger string
}

func kv(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

// Line is the log line the decoder reads.
func (e Event) Line() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "event=ml_detection action=%s level=%s kind=%s engine=%s score=%.4f threshold=%.4f sha256=%s path=%s size=%d",
		e.Action, e.Level, e.Kind, e.Engine, e.Score, e.Threshold, e.SHA256, kv(e.Path), e.Size)
	if len(e.Reasons) > 0 {
		fmt.Fprintf(&sb, " reasons=%s", kv(strings.Join(e.Reasons, "; ")))
	}
	if e.Trigger != "" {
		fmt.Fprintf(&sb, " trigger=%s", e.Trigger)
	}
	if e.Error != "" {
		fmt.Fprintf(&sb, " error=%s", kv(e.Error))
	}
	sb.WriteString(e.Trust.Fields())
	return sb.String()
}

// Checker is the on-access scanner's OnData hook.
type Checker struct {
	Model      *mlscore.Model // PE
	ELF        *mlscore.Model // nil: the heuristics alone
	Push       func(logType, line string)
	Quarantine func(path string) error
	// Mode, when set, is the policy's ml_action for the file (off when an
	// exclusion with the ml scope matches); unset or empty means detect.
	Mode func(path, sha string) string
	// Known, when set and true, leaves out files the known-malware hash
	// database already reports (and blocks).
	Known func(sha string) bool
	// Trust, when set, gives the signature and origin of a flagged file
	// (internal/filetrust), which Weigh folds into the verdict.
	Trust func(path, sha string, data []byte) filetrust.Info
	// Prevalence, when set, says on how many hosts of the group the hash
	// ran (internal/reputation; ok false: unknown), which Rare folds in.
	Prevalence func(sha string) (hosts int, ok bool)
	// Sighted, when set, says whether a program at path has its starts
	// reported (program_seen). Elsewhere (Program Files, the system folders)
	// the server counts 0 hosts for every file, which says nothing, so the
	// fleet is not asked.
	Sighted func(path string) bool

	mu   sync.Mutex
	last map[string]time.Time
}

// Check scores one file the scanner read.
// Check is the scanner's OnData hook; true when it reported the file.
func (c *Checker) Check(path, sha string, data []byte, trigger string) bool {
	mode := ModeDetect
	if c.Mode != nil {
		if m := c.Mode(path, sha); m != "" {
			mode = m
		}
	}
	if mode == ModeOff || (c.Known != nil && c.Known(sha)) {
		return false
	}
	v, ok := ClassifyAt(c.Model, c.ELF, data, path)
	if !ok || v.Level == "clean" {
		return false
	}
	// only flagged files are looked up: verifying a signature reads the
	// whole file again
	var trust filetrust.Info
	if c.Trust != nil {
		trust = c.Trust(path, sha, data)
		if v = Weigh(v, trust); v.Level == "clean" {
			return false
		}
		// asked only for what Rare could change: an unsigned file over the
		// malicious threshold but under the quarantine bar
		if c.Prevalence != nil && v.Kind == "pe" && v.Level == "malicious" && !v.Certain &&
			trust.Status == filetrust.StatusUnsigned && (c.Sighted == nil || c.Sighted(path)) {
			hosts, ok := c.Prevalence(sha)
			v = Rare(v, trust, hosts, ok)
		}
	}
	if !c.first(path + "|" + sha) {
		return false
	}
	e := Event{Verdict: v, Trust: trust, Action: "detected", SHA256: sha, Path: path, Size: int64(len(data)), Trigger: trigger}
	if mode == ModeBlock && v.Level == "malicious" && !v.Certain {
		e.Reasons = append(e.Reasons, "under the quarantine threshold (0.01% false positives): reported only")
	}
	if mode == ModeBlock && v.Level == "malicious" && v.Certain && c.Quarantine != nil {
		if err := c.Quarantine(path); err != nil {
			e.Error = err.Error()
			slog.Warn("mlscan: not quarantined", "path", path, "err", err)
		} else {
			e.Action = "quarantined"
		}
	}
	slog.Warn("mlscan: "+v.Level+" file", "path", path, "kind", v.Kind, "score", v.Score, "action", e.Action)
	c.Push(LogType, e.Line())
	return true
}

// first: the same file and content is reported once an hour at most (the
// scanner already skips unchanged files; this covers its cache resets).
func (c *Checker) first(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.last == nil || len(c.last) > 10000 {
		c.last = map[string]time.Time{}
	}
	if t, ok := c.last[key]; ok && now.Sub(t) < time.Hour {
		return false
	}
	c.last[key] = now
	return true
}
