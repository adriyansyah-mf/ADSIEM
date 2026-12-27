package filetrust

import (
	"fmt"
	"sync"
	"time"
)

// LogTypeSighting: decoders/program_seen.yaml. One line per program content
// (SHA-256) the agent scans as it starts, with its signature: the server
// counts on how many hosts of a group each hash runs (worker behavior.py,
// behavior_rare_program_hash), which a path cannot tell when a tool is
// renamed or moved.
const LogTypeSighting = "program_seen"

// Sightings reports each program hash once a day.
type Sightings struct {
	Push func(logType, line string)
	// Signature verifies the program (PathSignature); nil leaves it out.
	Signature func(path string) (status, publisher string)

	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

// Seen records a program the scanner hashed as it started.
func (s *Sightings) Seen(path, sha string, size int64) {
	if sha == "" || s.Push == nil {
		return
	}
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	t := now()
	s.mu.Lock()
	if last, ok := s.seen[sha]; ok && t.Sub(last) < 24*time.Hour {
		s.mu.Unlock()
		return
	}
	if s.seen == nil || len(s.seen) >= 20000 {
		s.seen = map[string]time.Time{}
	}
	s.seen[sha] = t
	s.mu.Unlock()
	line := fmt.Sprintf("event=program_seen sha256=%s path=%s size=%d", sha, kv(path), size)
	if s.Signature != nil {
		if st, pub := s.Signature(path); st != "" {
			line += " signature=" + st
			if pub != "" {
				line += " signer=" + kv(pub)
			}
		}
	}
	s.Push(LogTypeSighting, line)
}
