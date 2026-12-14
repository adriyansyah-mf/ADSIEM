package persist

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"unicode/utf16"
)

// taskXML is what a scheduled task's file (System32\Tasks) says it runs.
type taskXML struct {
	Settings struct {
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

// decodeTask reads a task file (UTF-16 with a byte order mark, as the Task
// Scheduler writes them, or UTF-8).
func decodeTask(b []byte) (commands []string, enabled bool, ok bool) {
	if len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
		be := b[0] == 0xfe
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if be {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			} else {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			}
		}
		b = []byte(string(utf16.Decode(u)))
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var t taskXML
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) {
		return r, nil // already UTF-8 whatever the declaration says
	}
	if err := d.Decode(&t); err != nil {
		return nil, false, false
	}
	for _, e := range t.Actions.Exec {
		c := strings.TrimSpace(e.Command)
		if c == "" {
			continue
		}
		if !strings.HasPrefix(c, `"`) && strings.ContainsAny(c, " \t") {
			c = `"` + c + `"`
		}
		if a := strings.TrimSpace(e.Arguments); a != "" {
			c += " " + a
		}
		commands = append(commands, c)
	}
	return commands, !strings.EqualFold(strings.TrimSpace(t.Settings.Enabled), "false"), true
}

// assessTask judges a new or changed scheduled task: what its enabled
// actions run, unless they and the enabled state are what they were.
func assessTask(path string, prev, cur []byte) (Item, bool) {
	cmds, enabled, ok := decodeTask(cur)
	if !ok || !enabled || len(cmds) == 0 {
		return Item{}, false
	}
	if prev != nil {
		if old, wasOn, ok := decodeTask(prev); ok && wasOn && strings.Join(old, "\n") == strings.Join(cmds, "\n") {
			return Item{}, false
		}
	}
	var it Item
	var r reasons
	for _, c := range cmds {
		got := AssessCommand(c, Unsigned)
		if len(got) == 0 {
			continue
		}
		if it.Command == "" {
			it.Command = c
			it.Target, _ = ProgramOf(Expand(c))
		}
		for _, x := range got {
			r.add(x)
		}
	}
	it.Reasons = r
	return it, len(r) > 0
}
