// Package filetrust answers two questions about a file a detection engine
// flagged, so the verdict can weigh them: who signed it, checked (not just
// read), and where it came from (the Mark of the Web).
//
// Signature: on Windows WinVerifyTrust checks the embedded Authenticode
// signature and, when there is none, the system catalogs (Windows' own
// binaries are catalog-signed). Revocation is not checked online (no network
// wait on a scan); a certificate in the Disallowed store still fails. A file
// inside a container, or any file on Linux, gets only the embedded
// signature's publisher, read without verification (internal/authenticode).
//
// Origin: Windows writes a Zone.Identifier stream next to a file a browser,
// mail client or archiver saved from the internet (ZoneId 3) or an untrusted
// site (4), often with the page and the download URL. A file inside a
// container takes the container's mark.
//
// Nothing here runs the file or reaches the network.
package filetrust

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/siem-platform/agent/internal/authenticode"
	"github.com/siem-platform/agent/internal/unpack"
)

// Signature statuses.
const (
	// StatusVerified: an embedded signature that chains to a trusted root.
	StatusVerified = "verified"
	// StatusCatalog: no embedded signature, but a system catalog signs the
	// file's hash (Windows components, drivers).
	StatusCatalog = "catalog"
	// StatusInvalid: the signature does not match the file (it was changed
	// after signing) or its certificate is explicitly distrusted.
	StatusInvalid = "invalid"
	// StatusUntrusted: signed, but the chain does not verify for another
	// reason (unknown root, expired without a timestamp). Neither good nor bad.
	StatusUntrusted = "untrusted"
	// StatusUnverified: an embedded signature that could not be checked (a
	// file inside a container, or not on Windows).
	StatusUnverified = "unverified"
	// StatusUnsigned: no embedded signature and, on Windows, no catalog.
	StatusUnsigned = "unsigned"
)

// Zones of the Mark of the Web (URLZONE).
const (
	ZoneNone      = -1 // no mark (or not Windows)
	ZoneLocal     = 0
	ZoneIntranet  = 1
	ZoneTrusted   = 2
	ZoneInternet  = 3
	ZoneUntrusted = 4
)

// Info is what is known about one file.
type Info struct {
	PE        bool   // a PE file: the signature fields apply
	Status    string // one of the Status constants; "" when not PE
	Publisher string // the signing certificate's subject, when there is one
	Zone      int    // ZoneNone or a URLZONE
	HostURL   string // where it was downloaded from (Zone.Identifier HostUrl)
	Referrer  string // the page that linked it (ReferrerUrl)
}

// Trusted reports a signature the OS verified (embedded or catalog).
func (i Info) Trusted() bool { return i.Status == StatusVerified || i.Status == StatusCatalog }

// FromInternet reports a file marked as downloaded from the internet or an
// untrusted zone.
func (i Info) FromInternet() bool { return i.Zone >= ZoneInternet }

// Fields renders the info for a key="value" log line: " signature=..." and
// the rest, empty parts left out.
func (i Info) Fields() string {
	var sb strings.Builder
	if i.Status != "" {
		sb.WriteString(" signature=" + i.Status)
	}
	if i.Publisher != "" {
		sb.WriteString(" signer=" + kv(i.Publisher))
	}
	if i.Zone > ZoneLocal { // the zero Info prints nothing
		sb.WriteString(" zone=" + strconv.Itoa(i.Zone))
	}
	if i.HostURL != "" {
		sb.WriteString(" origin_url=" + kv(i.HostURL))
	}
	if i.Referrer != "" {
		sb.WriteString(" origin_referrer=" + kv(i.Referrer))
	}
	return sb.String()
}

func kv(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", " ")
	return `"` + s + `"`
}

// ParseZoneIdentifier reads a Zone.Identifier stream:
//
//	[ZoneTransfer]
//	ZoneId=3
//	ReferrerUrl=https://example.org/page
//	HostUrl=https://example.org/file.zip
//
// A stream without a ZoneId gives ZoneNone.
func ParseZoneIdentifier(b []byte) (zone int, host, referrer string) {
	zone = ZoneNone
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if u16 := utf16LE(b); u16 != nil {
		b = u16
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "zoneid":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 4 {
				zone = n
			}
		case "hosturl":
			host = clip(v)
		case "referrerurl":
			referrer = clip(v)
		}
	}
	return zone, host, referrer
}

// utf16LE decodes a UTF-16LE stream (with its BOM; some tools write one),
// nil when b is not one.
func utf16LE(b []byte) []byte {
	if len(b) < 2 || b[0] != 0xff || b[1] != 0xfe {
		return nil
	}
	b = b[2:]
	out := make([]byte, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if b[i+1] == 0 && b[i] < 0x80 {
			out = append(out, b[i])
		} else {
			out = append(out, '?')
		}
	}
	return out
}

// clip bounds a URL taken from the file system (an attacker can write any
// stream).
func clip(s string) string {
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

// Zone is the Mark of the Web zone of the file at path (ZoneNone without
// one, and always on systems other than Windows).
func Zone(path string) int {
	z, _, _ := readZone(path)
	return z
}

// Checker caches answers by path and content: the same file is flagged by
// several engines and on every rescan.
type Checker struct {
	// verify and zoneOf default to the OS implementations (tests replace them).
	verify func(path string) (status, publisher string)
	zoneOf func(path string) (zone int, host, referrer string)

	mu    sync.Mutex
	cache map[string]Info
	paths map[string]pathSig
}

type pathSig struct {
	size, mtime       int64
	status, publisher string
}

// PathSignature verifies the signature of the file at path, cached by path,
// size and modification time (a DLL loaded by many processes is checked
// once). "" on systems without an OS trust store, or when the file is gone.
func (c *Checker) PathSignature(path string) (status, publisher string) {
	if !canVerify && c.verify == nil {
		return "", ""
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return "", ""
	}
	c.mu.Lock()
	if p, ok := c.paths[path]; ok && p.size == st.Size() && p.mtime == st.ModTime().UnixNano() {
		c.mu.Unlock()
		return p.status, p.publisher
	}
	c.mu.Unlock()
	verify := c.verify
	if verify == nil {
		verify = verifyFile
	}
	status, publisher = verify(path)
	c.mu.Lock()
	if c.paths == nil || len(c.paths) >= cacheMax {
		c.paths = map[string]pathSig{}
	}
	c.paths[path] = pathSig{size: st.Size(), mtime: st.ModTime().UnixNano(), status: status, publisher: publisher}
	c.mu.Unlock()
	return status, publisher
}

const cacheMax = 4096

// Lookup returns the info for the file at path whose content is data. path
// may be "outer|inner" (a file inside a container, unpack.Sep): its origin is
// the container's and its signature is read from data, unverified.
func (c *Checker) Lookup(path, sha string, data []byte) Info {
	key := path + "\x00" + sha
	c.mu.Lock()
	if in, ok := c.cache[key]; ok {
		c.mu.Unlock()
		return in
	}
	c.mu.Unlock()

	verify, zoneOf := c.verify, c.zoneOf
	if verify == nil {
		verify = verifyFile
	}
	if zoneOf == nil {
		zoneOf = readZone
	}
	outer := unpack.Outer(path)
	in := Info{Zone: ZoneNone}
	in.Zone, in.HostURL, in.Referrer = zoneOf(outer)
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		in.PE = true
		if outer == path && canVerify {
			in.Status, in.Publisher = verify(path)
		}
		if in.Status == "" || in.Publisher == "" {
			s, err := authenticode.Parse(bytes.NewReader(data), int64(len(data)))
			switch {
			case err == nil:
				if in.Status == "" {
					in.Status = StatusUnverified
				}
				in.Publisher = s.Publisher
			case in.Status == "":
				in.Status = StatusUnsigned
			}
		}
	}

	c.mu.Lock()
	if c.cache == nil || len(c.cache) >= cacheMax {
		c.cache = map[string]Info{}
	}
	c.cache[key] = in
	c.mu.Unlock()
	return in
}
