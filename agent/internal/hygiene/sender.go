package hygiene

import (
	"log/slog"
	"os"
	"time"

	"github.com/siem-platform/agent/internal/client"
	"github.com/siem-platform/agent/internal/config"
)

// Interval is how often a hygiene report is sent without being asked.
const Interval = 5 * time.Minute

// scanNow wakes the sender for an immediate report (task hygiene_scan).
// Buffered by one: several requests while a report is being collected
// make one more report, not a queue of them.
var scanNow = make(chan struct{}, 1)

// ScanNow asks for a hygiene report as soon as possible. It never blocks.
func ScanNow() bool {
	select {
	case scanNow <- struct{}{}:
		return true
	default:
		return false // one is already pending
	}
}

// Start launches a background goroutine that collects and ships hygiene reports.
func Start(cfg *config.Config, c *client.Client) {
	go func() {
		// stagger first report so enrollment has settled
		select {
		case <-time.After(30 * time.Second):
		case <-scanNow:
		}
		for {
			report(cfg, c)
			select {
			case <-time.After(Interval):
			case <-scanNow:
				slog.Info("hygiene scan requested")
			}
		}
	}()
}

func report(cfg *config.Config, c *client.Client) {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = cfg.Agent.Name
	}
	r, err := Collect(cfg.Agent.ID, hostname)
	if err != nil {
		slog.Warn("hygiene collect failed", "err", err)
		return
	}
	if err := c.PostWithRetry("/api/hygiene", r, 3); err != nil {
		slog.Warn("hygiene send failed", "err", err)
		return
	}
	slog.Info("hygiene reported", "score", r.Score, "issues", len(r.Issues), "packages", len(r.Packages))
}
