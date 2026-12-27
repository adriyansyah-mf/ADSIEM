// Package amsi makes the agent an AMSI provider on Windows: Windows hands
// every script, macro and in-memory .NET assembly to the registered
// providers before it runs, deobfuscated, and refuses to run what one calls
// malware. The provider is a small DLL (provider/siem_amsi.c) that passes the
// content to the agent over a named pipe and returns its verdict; the agent
// judges it with the script scanner (internal/scriptscan: the YARA rules) and
// in script_scan block mode the script never runs. Group policy
// amsi_provider: on registers the DLL, off removes it.
//
// Without the provider the agent still sees AMSI content through the AMSI
// ETW provider, but only after it ran (block mode then stops the process).
package amsi

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// PipeName is where the agent listens for the DLL.
const PipeName = `\\.\pipe\siem-agent-amsi`

// CLSID is the provider's class id (siem_amsi.c CLSID_SiemAmsi).
const CLSID = "{7D3A5E2C-4B19-4C8E-9F6A-1E2D3C4B5A69}"

const (
	headerSize = 40
	maxName    = 1024
	// MaxContent is what the DLL sends at most (longer content is cut).
	MaxContent = 4 << 20
	// MaxRequest bounds a request the agent reads.
	MaxRequest = headerSize + 2*maxName + MaxContent
)

// Request is one AMSI scan the DLL forwarded.
type Request struct {
	PID       uint32
	App       string // AMSI app name ("PowerShell_C:\...\powershell.exe_10.0.26100.1")
	Name      string // content name (a script path, a URL), often empty
	Content   []byte // as AMSI gave it: UTF-16LE text, or bytes (.NET assembly)
	Truncated bool
	Session   uint64
}

func u16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func enc16(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

var errBad = errors.New("amsi: malformed request")

// ParseRequest decodes the DLL's request.
func ParseRequest(b []byte) (Request, error) {
	if len(b) < headerSize || string(b[:4]) != "SAMI" || binary.LittleEndian.Uint32(b[4:]) != 1 {
		return Request{}, errBad
	}
	app := int(binary.LittleEndian.Uint32(b[12:]))
	name := int(binary.LittleEndian.Uint32(b[16:]))
	content := int(binary.LittleEndian.Uint32(b[20:]))
	if app > maxName || name > maxName || app%2 != 0 || name%2 != 0 || content > MaxContent ||
		len(b) != headerSize+app+name+content {
		return Request{}, errBad
	}
	r := Request{
		PID:       binary.LittleEndian.Uint32(b[8:]),
		Truncated: binary.LittleEndian.Uint32(b[24:])&1 != 0,
		Session:   binary.LittleEndian.Uint64(b[32:]),
	}
	p := b[headerSize:]
	r.App, r.Name = u16(p[:app]), u16(p[app:app+name])
	r.Content = p[app+name:]
	return r, nil
}

// EncodeRequest is what the DLL sends (for tests).
func EncodeRequest(r Request) []byte {
	app, name := enc16(r.App), enc16(r.Name)
	b := make([]byte, headerSize, headerSize+len(app)+len(name)+len(r.Content))
	copy(b, "SAMI")
	binary.LittleEndian.PutUint32(b[4:], 1)
	binary.LittleEndian.PutUint32(b[8:], r.PID)
	binary.LittleEndian.PutUint32(b[12:], uint32(len(app)))
	binary.LittleEndian.PutUint32(b[16:], uint32(len(name)))
	binary.LittleEndian.PutUint32(b[20:], uint32(len(r.Content)))
	if r.Truncated {
		binary.LittleEndian.PutUint32(b[24:], 1)
	}
	binary.LittleEndian.PutUint64(b[32:], r.Session)
	b = append(b, app...)
	b = append(b, name...)
	return append(b, r.Content...)
}

// Reply is the agent's answer.
func Reply(detected bool) []byte {
	b := []byte("SAMR\x00\x00\x00\x00")
	if detected {
		b[4] = 1
	}
	return b
}

// Text returns script content as UTF-8: UTF-16LE text when it looks like it
// (every other byte zero for ASCII), else the bytes as they are (a .NET
// assembly); the same rule as the AMSI ETW path (winsensor).
func Text(b []byte) []byte {
	if len(b) < 2 || len(b)%2 != 0 || b[0] == 'M' && b[1] == 'Z' {
		return b
	}
	zeros, n := 0, len(b)/2
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	if zeros*10 < n*6 {
		return b
	}
	return []byte(u16(b))
}
