package appcontrol

import (
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/siem-platform/agent/internal/authenticode"
)

// HashRule denies one file by its Authenticode digests (upper-case hex),
// written straight into the policy: unlike Learned, the file need not exist
// when the policy is built, so a quarantined program stays denied.
type HashRule struct {
	Name   string `json:"name"` // the file name, for the rule's FriendlyName
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// MaxHashes bounds the files denied by hash.
const MaxHashes = 1000

var (
	hex40 = regexp.MustCompile(`^[0-9A-F]{40}$`)
	hex64 = regexp.MustCompile(`^[0-9A-F]{64}$`)
)

// WithHashes adds the hash rules, dropping malformed ones and control
// characters in names.
func (p Plan) WithHashes(rules []HashRule) Plan {
	p.Hashes = nil
	seen := map[string]bool{}
	for _, r := range rules {
		r.SHA1, r.SHA256 = strings.ToUpper(r.SHA1), strings.ToUpper(r.SHA256)
		if !hex40.MatchString(r.SHA1) || !hex64.MatchString(r.SHA256) || seen[r.SHA256] {
			continue
		}
		seen[r.SHA256] = true
		r.Name = strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return -1
			}
			return c
		}, r.Name)
		if len(r.Name) > 100 {
			r.Name = r.Name[:100]
		}
		p.Hashes = append(p.Hashes, r)
	}
	sort.Slice(p.Hashes, func(i, j int) bool { return p.Hashes[i].SHA256 < p.Hashes[j].SHA256 })
	return p
}

// hashScript adds the plan's hash rules to the policy in $doc: a Deny per
// digest in FileRules, referenced from the user-mode signing scenario (12).
func hashScript(p Plan) string {
	if len(p.Hashes) == 0 {
		return ""
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("'step: hash rules'")
	w("$ns = $doc.SiPolicy.NamespaceURI")
	w("$fr = $doc.SiPolicy['FileRules']")
	w("if (-not $fr) { $fr = $doc.SiPolicy.InsertBefore($doc.CreateElement('FileRules', $ns), $doc.SiPolicy['Signers']) }")
	w("$um = @($doc.SiPolicy['SigningScenarios'].ChildNodes | Where-Object { $_.LocalName -eq 'SigningScenario' -and $_.GetAttribute('Value') -eq '12' })[0]")
	w("if (-not $um) { throw 'the policy has no user-mode signing scenario' }")
	w("$ps = $um['ProductSigners']")
	w("if (-not $ps) { $ps = $um.AppendChild($doc.CreateElement('ProductSigners', $ns)) }")
	w("$refs = $ps['FileRulesRef']")
	w("if (-not $refs) { $refs = $ps.AppendChild($doc.CreateElement('FileRulesRef', $ns)) }")
	w("function Add-SiemDeny([string]$id, [string]$name, [string]$hash) {")
	w("  $d = $doc.CreateElement('Deny', $ns); $d.SetAttribute('ID', $id); $d.SetAttribute('FriendlyName', $name); $d.SetAttribute('Hash', $hash)")
	w("  [void]$fr.AppendChild($d)")
	w("  $r = $doc.CreateElement('FileRuleRef', $ns); $r.SetAttribute('RuleID', $id)")
	w("  [void]$refs.AppendChild($r)")
	w("}")
	for i, h := range p.Hashes {
		id := fmt.Sprintf("ID_DENY_SIEM_H_%d", i+1)
		w("Add-SiemDeny %s %s %s", psQuote(id+"_SHA1"), psQuote(h.Name+" Hash Sha1"), psQuote(h.SHA1))
		w("Add-SiemDeny %s %s %s", psQuote(id+"_SHA256"), psQuote(h.Name+" Hash Sha256"), psQuote(h.SHA256))
	}
	return b.String()
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (c *Controller) digest(path string) (authenticode.Hashes, error) {
	if c.Digest != nil {
		return c.Digest(path)
	}
	return authenticode.DigestFile(path)
}

// LearnFile denies a Windows program a detection engine stopped (static ML,
// YARA, the known-malware set, an analyst's quarantine) by its Authenticode
// hash from the next reconcile on, so the same file cannot start again.
// Files whose signature Windows trusts (signed, or a catalog-signed Windows
// component) are never denied by hash: a quarantined copy of a system
// program has the same hash as the original. It reports whether the file is
// denied by hash now.
func (c *Controller) LearnFile(path, reason string) bool {
	if !winAbs.MatchString(path) {
		return false
	}
	if c.Trusted != nil && c.Trusted(path) {
		slog.Info("appcontrol: trusted signed file not denied by hash", "path", path, "reason", reason)
		return false
	}
	h, err := c.digest(path)
	if err != nil {
		return false // not a PE, or gone
	}
	c.mu.Lock()
	c.load()
	for _, r := range c.st.Hashes {
		if r.SHA256 == h.SHA256 {
			c.mu.Unlock()
			return true
		}
	}
	c.st.Hashes = append(c.st.Hashes, HashRule{Name: baseName(path), SHA1: h.SHA1, SHA256: h.SHA256})
	if len(c.st.Hashes) > MaxHashes {
		c.st.Hashes = c.st.Hashes[len(c.st.Hashes)-MaxHashes:]
	}
	c.save()
	wake := c.wake
	c.mu.Unlock()
	select {
	case wake <- struct{}{}:
	default:
	}
	return true
}

// ForgetFile lifts the hash and path denies of a file given back (restored
// from quarantine: a false positive).
func (c *Controller) ForgetFile(path string) {
	h, herr := c.digest(path)
	c.mu.Lock()
	c.load()
	changed := false
	if herr == nil {
		kept := c.st.Hashes[:0]
		for _, r := range c.st.Hashes {
			if r.SHA256 == h.SHA256 {
				changed = true
				continue
			}
			kept = append(kept, r)
		}
		c.st.Hashes = kept
	}
	keptPaths := c.st.Learned[:0]
	for _, f := range c.st.Learned {
		if strings.EqualFold(f, path) {
			changed = true
			continue
		}
		keptPaths = append(keptPaths, f)
	}
	c.st.Learned = keptPaths
	if changed {
		c.save()
	}
	wake := c.wake
	c.mu.Unlock()
	if changed {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}
