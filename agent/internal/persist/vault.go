package persist

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/siem-platform/agent/internal/atomicfile"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// VaultDir is the vault's folder in the agent's state directory.
const VaultDir = "persistence_vault"

// What a revert did, so the restore knows what to undo.
const (
	KindFileMoved    = "file_moved"    // a new file, moved into the vault
	KindFileRestored = "file_restored" // a changed file, its previous content written back
	KindRegistry     = "registry"      // a value deleted or set back
	KindService      = "service"       // a service set to disabled
	KindTask         = "task"          // a scheduled task disabled
)

// Record is one revert. Data (the file's content as the agent found it) is
// beside it in <id>.bin.
type Record struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Mechanism string    `json:"mechanism"`
	Location  string    `json:"location"`
	Command   string    `json:"command,omitempty"`
	Mode      uint32    `json:"mode,omitempty"` // file permissions
	// registry: the value as the agent found it (Existed false: there was
	// none before, the agent deleted it)
	Hive    string `json:"hive,omitempty"`
	Key     string `json:"key,omitempty"`
	Name    string `json:"name,omitempty"`
	Type    uint32 `json:"type,omitempty"`
	Value   string `json:"value,omitempty"`
	Start   uint32 `json:"start,omitempty"` // service: its Start before
	Task    string `json:"task,omitempty"`  // task: its name
	Restore bool   `json:"restored,omitempty"`
}

// Vault keeps what the agent took out.
type Vault struct {
	Dir string
	mu  sync.Mutex
}

var idRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}-[0-9a-f]{8}$`)

func newID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b)
}

// Save stores rec (and data, nil for none) and returns its id.
func (v *Vault) Save(rec Record, data []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return "", err
	}
	rec.ID = newID()
	rec.Time = time.Now().UTC()
	if data != nil {
		if err := atomicfile.Write(filepath.Join(v.Dir, rec.ID+".bin"), data, 0o600); err != nil {
			return "", err
		}
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := atomicfile.Write(filepath.Join(v.Dir, rec.ID+".json"), b, 0o600); err != nil {
		return "", err
	}
	return rec.ID, nil
}

// Load returns a record and its data.
func (v *Vault) Load(id string) (Record, []byte, error) {
	if !idRe.MatchString(id) {
		return Record{}, nil, fmt.Errorf("persistence vault: bad id %q", id)
	}
	b, err := os.ReadFile(filepath.Join(v.Dir, id+".json"))
	if err != nil {
		return Record{}, nil, fmt.Errorf("persistence vault: %w", err)
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return Record{}, nil, err
	}
	data, err := os.ReadFile(filepath.Join(v.Dir, id+".bin"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Record{}, nil, err
	}
	return rec, data, nil
}

func (v *Vault) markRestored(rec Record) {
	rec.Restore = true
	b, _ := json.MarshalIndent(rec, "", "  ")
	if err := atomicfile.Write(filepath.Join(v.Dir, rec.ID+".json"), b, 0o600); err != nil {
		slog.Warn("persistence vault: restored flag not saved", "id", rec.ID, "err", err)
	}
}

// MoveFile takes a new file out of place: its content goes to the vault
// and the file is removed.
func (v *Vault) MoveFile(mechanism, path, command string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	data, err := readCapped(path, maxVaultFile)
	if err != nil {
		return "", err
	}
	id, err := v.Save(Record{Kind: KindFileMoved, Mechanism: mechanism, Location: path, Command: command,
		Mode: uint32(st.Mode().Perm())}, data)
	if err != nil {
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return id, err
	}
	return id, nil
}

// RestoreFile puts a changed file's previous content back; what the agent
// found goes to the vault.
func (v *Vault) RestoreFile(mechanism, path, command string, previous []byte) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	data, err := readCapped(path, maxVaultFile)
	if err != nil {
		return "", err
	}
	id, err := v.Save(Record{Kind: KindFileRestored, Mechanism: mechanism, Location: path, Command: command,
		Mode: uint32(st.Mode().Perm())}, data)
	if err != nil {
		return "", err
	}
	return id, writeInPlace(path, previous)
}

// writeInPlace rewrites the file keeping its inode, owner and mode.
func writeInPlace(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

const maxVaultFile = 8 << 20

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d MB", path, max>>20)
	}
	return data, nil
}

// Restore undoes a revert (the persistence_restore task).
func (v *Vault) Restore(id string) (Record, error) {
	rec, data, err := v.Load(id)
	if err != nil {
		return rec, err
	}
	switch rec.Kind {
	case KindFileMoved:
		if _, err := os.Lstat(rec.Location); err == nil {
			return rec, fmt.Errorf("%s exists again; move it away first", rec.Location)
		}
		if err := os.MkdirAll(filepath.Dir(rec.Location), 0o755); err != nil {
			return rec, err
		}
		if err := os.WriteFile(rec.Location, data, os.FileMode(rec.Mode)); err != nil {
			return rec, err
		}
		os.Chmod(rec.Location, os.FileMode(rec.Mode)) // WriteFile's mode is masked by the umask
	case KindFileRestored:
		if err := writeInPlace(rec.Location, data); err != nil {
			return rec, err
		}
	default:
		if err := restorePlatform(rec); err != nil {
			return rec, err
		}
	}
	v.markRestored(rec)
	return rec, nil
}
