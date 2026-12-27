package task

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/siem-platform/agent/internal/client"
	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/firewall"
	"github.com/siem-platform/agent/internal/hygiene"
)

type TaskDef struct {
	ID       string         `json:"id"`
	TaskType string         `json:"task_type"`
	Params   map[string]any `json:"params"`
}

type TaskResult struct {
	Status string `json:"status"` // done | failed
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

type Runner struct {
	cfg      *config.Config
	client   *client.Client
	fw       *firewall.Engine
	inflight sync.Map
	// serial runs the tasks that change the host's network state one at a
	// time, in the order they were dispatched (see serialTask).
	serialOnce sync.Once
	serial     chan TaskDef
	// exec and submit replace execute and submitResult in tests.
	exec   func(TaskDef) (any, error)
	submit func(string, TaskResult)
	// FileScan runs a file_scan task (internal/fullscan, set by main): kind
	// quick, full or custom, paths for custom; it returns the summary.
	FileScan func(kind string, paths []string, requested string) (any, error)
	// PersistRestore undoes a persistence guard revert (internal/persist,
	// set by main): id is the backup field of its persistence_guard line.
	PersistRestore func(id string) (any, error)
}

func NewRunner(cfg *config.Config, c *client.Client, fw *firewall.Engine) *Runner {
	initQuarantineState(stateDirFor(cfg))
	return &Runner{cfg: cfg, client: c, fw: fw}
}

// StateDir is the agent's state directory (quarantine records, saved sets).
func StateDir(cfg *config.Config) string { return stateDirFor(cfg) }

// OnQuarantine, when set, gets the host path of a file about to be
// quarantined (automatically or by the quarantine_file task), and OnRestored
// the path of one restore_file gave back: on Windows App Control denies the
// file by its Authenticode hash and lifts that deny again.
var (
	OnQuarantine func(path string)
	OnRestored   func(path string)
)

// QuarantineFile stops every process running the file, then locks the file as
// the quarantine_file task does (restorable with restore_file); the
// known-malware check and static ML use it in block mode. Locking alone leaves
// a program that already runs untouched: on a compromised host a quarantined
// miner kept scanning the internet from memory for two days.
func QuarantineFile(path string) error {
	_, err := quarantineAndStop(path)
	return err
}

// QuarantineOutcome is a quarantine_file result: the record, plus the host
// path it resolved to when the reported path came from another mount
// namespace, and the processes stopped because they ran the file.
type QuarantineOutcome struct {
	QuarantineRecord
	RequestedPath string `json:"requested_path,omitempty"`
	StoppedPIDs   []int  `json:"stopped_pids,omitempty"`
}

// quarantineAndStop resolves path to the file on the host (hostTarget), stops
// the programs running it, then locks it.
func quarantineAndStop(path string) (QuarantineOutcome, error) {
	target, err := hostTarget(path)
	if err != nil {
		return QuarantineOutcome{}, fmt.Errorf("quarantine_file: %w", err)
	}
	if err := assertQuarantinable(target); err != nil {
		return QuarantineOutcome{}, err
	}
	// Everything quarantine would refuse is refused before a process is
	// stopped: a symlink to /usr/bin/sshd must not cost the host its sshd.
	if err := preflightQuarantine(target); err != nil {
		return QuarantineOutcome{}, err
	}
	if OnQuarantine != nil {
		OnQuarantine(target) // while the file can still be read
	}
	out := QuarantineOutcome{StoppedPIDs: StopRunning(target)}
	if abs, err := filepath.Abs(filepath.Clean(path)); err == nil && target != abs {
		out.RequestedPath = path
		slog.Info("quarantine: reported path is a file in another mount namespace", "path", path, "host_path", target)
	}
	rec, err := quarantineFile(target)
	out.QuarantineRecord = rec
	return out, err
}

// StopProcess kills one process with kill_process's guards (never pid 1/4,
// the agent, its ancestors, or protected and critical system processes):
// the file scanner stops the program that dropped a file it quarantined.
func StopProcess(pid int) error {
	_, err := killProcess(pid, true, 1)
	return err
}

// StopRunning kills the processes whose executable is path, with
// kill_process's guards (never pid 1/4, the agent, its ancestors, or protected
// and critical system processes): SIGTERM then SIGKILL after a second on
// Linux, TerminateProcess on Windows. It returns the pids stopped.
func StopRunning(path string) []int {
	var stopped []int
	for _, pid := range processesRunning(path) {
		res, err := killProcess(pid, true, 1)
		if err != nil {
			slog.Warn("quarantine: could not stop a process running the file", "path", path, "pid", pid, "err", err)
			continue
		}
		stopped = append(stopped, pid)
		slog.Info("quarantine: stopped a process running the file", "path", path, "pid", pid, "comm", res.Comm,
			"signal", res.Signal)
	}
	return stopped
}

func stateDirFor(cfg *config.Config) string {
	if cfg != nil && cfg.Agent.StateDir != "" {
		return cfg.Agent.StateDir
	}
	return "/var/lib/siem-agent"
}

// serialTask reports whether a task type changes the host's network state.
// Those run one at a time in dispatch order: run concurrently, an
// isolate_host and an unisolate_host delivered in one heartbeat raced, the
// isolate finished last and left the host isolated (re-applied every time
// the server's address changed) though the analyst had released it.
func serialTask(taskType string) bool {
	switch taskType {
	case "isolate_host", "unisolate_host", "block_ip", "unblock_ip", "firewall_flush":
		return true
	}
	return false
}

// Dispatch runs a task, skipping it if already in flight. Tasks that change
// the host's network state (serialTask) are queued and run in the order
// Dispatch was called; the others run in their own goroutine.
func (r *Runner) Dispatch(task TaskDef) {
	if _, loaded := r.inflight.LoadOrStore(task.ID, true); loaded {
		return
	}
	if serialTask(task.TaskType) {
		r.serialOnce.Do(func() {
			r.serial = make(chan TaskDef, 256)
			go func() {
				for t := range r.serial {
					r.run(t)
				}
			}()
		})
		r.serial <- task
		return
	}
	go r.run(task)
}

func (r *Runner) run(task TaskDef) {
	defer r.inflight.Delete(task.ID)
	exec, submit := r.exec, r.submit
	if exec == nil {
		exec = r.execute
	}
	if submit == nil {
		submit = r.submitResult
	}
	result, err := exec(task)
	tr := TaskResult{Status: "done", Result: result}
	if err != nil {
		tr.Status = "failed"
		tr.Error = err.Error()
		slog.Error("task failed", "id", task.ID, "type", task.TaskType, "err", err)
	} else {
		slog.Info("task done", "id", task.ID, "type", task.TaskType)
	}
	submit(task.ID, tr)
}

func (r *Runner) execute(task TaskDef) (any, error) {
	switch task.TaskType {
	case "process_list":
		return collectProcesses()
	case "netstat":
		return collectNetstat()
	case "file_list":
		path, _ := task.Params["path"].(string)
		if path == "" {
			path = os.TempDir()
		}
		maxDepth := 2
		if d, ok := task.Params["max_depth"].(float64); ok {
			maxDepth = int(d)
		}
		return collectFileList(path, maxDepth)
	case "file_get":
		path, _ := task.Params["path"].(string)
		if path == "" {
			return nil, fmt.Errorf("path is required")
		}
		return collectFileGet(path)
	case "persistence_check":
		return collectPersistenceCheck()
	case "users_list":
		return collectUsersList()
	case "dmesg_tail":
		lines := 200
		if l, ok := task.Params["lines"].(float64); ok {
			lines = int(l)
		}
		return collectDmesgTail(lines)
	case "open_files":
		limit := 50
		if l, ok := task.Params["limit"].(float64); ok {
			limit = int(l)
		}
		return collectOpenFiles(limit)
	case "yara_scan":
		path, _ := task.Params["path"].(string)
		if path == "" {
			path = os.TempDir()
		}
		recursive, _ := task.Params["recursive"].(bool)
		rulesRaw, _ := task.Params["rules"].([]any)
		return heavyScan(func() (YaraScanResult, error) { return runYaraScan(path, recursive, rulesRaw) })
	case "file_scan":
		if r.FileScan == nil {
			return nil, fmt.Errorf("file scanning is not available on this agent")
		}
		kind, _ := task.Params["kind"].(string)
		var paths []string
		if raw, ok := task.Params["paths"].([]any); ok {
			for _, p := range raw {
				if s, ok := p.(string); ok {
					paths = append(paths, s)
				}
			}
		}
		return r.FileScan(kind, paths, "task "+task.ID)
	case "persistence_restore":
		if r.PersistRestore == nil {
			return nil, fmt.Errorf("the persistence guard is not running on this agent")
		}
		id, _ := task.Params["id"].(string)
		if id == "" {
			return nil, fmt.Errorf("id is required (the backup field of the persistence_guard alert)")
		}
		return r.PersistRestore(id)
	case "memory_scan":
		pid, _ := task.Params["pid"].(float64) // 0: every process
		rulesRaw, _ := task.Params["rules"].([]any)
		return heavyScan(func() (MemoryScanResult, error) { return runMemoryScan(int(pid), rulesRaw) })

	case "isolate_host":
		return r.handleIsolateHost()
	case "unisolate_host":
		return r.handleUnisolateHost()
	case "block_ip":
		return r.handleBlockIP(task.Params)
	case "unblock_ip":
		return r.handleUnblockIP(task.Params)
	case "firewall_list":
		return r.handleFirewallList()
	case "firewall_flush":
		return r.handleFirewallFlush()

	case "kill_process":
		return r.handleKillProcess(task.Params)
	case "quarantine_file":
		return r.handleQuarantineFile(task.Params)
	case "restore_file":
		return r.handleRestoreFile(task.Params)
	case "agent_integrity":
		return r.handleAgentIntegrity()
	case "hygiene_scan":
		// the report itself goes to /api/hygiene like the periodic one
		return map[string]any{"queued": hygiene.ScanNow()}, nil

	default:
		return nil, fmt.Errorf("unknown task type: %s", task.TaskType)
	}
}

func (r *Runner) submitResult(taskID string, tr TaskResult) {
	body, _ := json.Marshal(tr)
	url := fmt.Sprintf("/api/tasks/%s/result", taskID)
	resp, err := r.client.PostRaw(url, bytes.NewReader(body))
	if err != nil {
		slog.Error("task result submit failed", "id", taskID, "err", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		slog.Warn("task result rejected", "id", taskID, "status", resp.StatusCode)
	}
}
