//go:build linux

package persist

import (
	"errors"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
)

var homes = []string{"/root", "/home/*"}

func inHomes(mechanism string, rels ...string) []Pattern {
	var out []Pattern
	for _, h := range homes {
		for _, r := range rels {
			out = append(out, Pattern{Mechanism: mechanism, Glob: h + "/" + r})
		}
	}
	return out
}

func globs(mechanism string, gs ...string) []Pattern {
	out := make([]Pattern, 0, len(gs))
	for _, g := range gs {
		out = append(out, Pattern{Mechanism: mechanism, Glob: g})
	}
	return out
}

// Patterns are the Linux persistence files.
func Patterns(_ *Vault) []Pattern {
	var p []Pattern
	p = append(p, globs("cron", "/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*", "/etc/cron.hourly/*",
		"/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/*",
		"/var/spool/cron/crontabs/*", "/var/spool/cron/tabs/*")...)
	for _, d := range []string{"/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"} {
		p = append(p, globs("systemd", d+"/*.service", d+"/*.timer", d+"/*.socket", d+"/*.path", d+"/*.d/*.conf")...)
	}
	p = append(p, inHomes("systemd", ".config/systemd/user/*.service", ".config/systemd/user/*.timer")...)
	p = append(p, globs("init_script", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/init.d/*")...)
	p = append(p, globs("shell_profile", "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc", "/etc/bashrc",
		"/etc/zsh/zshrc", "/etc/zshrc", "/etc/environment")...)
	p = append(p, inHomes("shell_profile", ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
		".zshrc", ".zprofile", ".zlogin")...)
	p = append(p, globs("ld_preload", "/etc/ld.so.preload")...)
	p = append(p, globs("udev", "/etc/udev/rules.d/*")...)
	p = append(p, globs("autostart", "/etc/xdg/autostart/*.desktop")...)
	p = append(p, inHomes("autostart", ".config/autostart/*.desktop")...)
	p = append(p, globs("motd", "/etc/update-motd.d/*")...)
	return p
}

var systemUnitDirs = []string{"/etc/systemd/system/", "/run/systemd/system/", "/lib/systemd/system/", "/usr/lib/systemd/system/"}

// AfterRevert makes systemd forget a unit the agent took out and stops it.
func AfterRevert(mechanism, path string, moved bool) {
	if mechanism != "systemd" {
		return
	}
	system := false
	for _, d := range systemUnitDirs {
		if strings.HasPrefix(path, d) {
			system = true
		}
	}
	if !system {
		return // a user's unit: their systemd reads it at their next login
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		slog.Warn("persistence: systemctl daemon-reload", "err", err, "out", strings.TrimSpace(string(out)))
	}
	if !moved || strings.HasSuffix(filepath.Dir(path), ".d") {
		return
	}
	unit := filepath.Base(path)
	if out, err := exec.Command("systemctl", "stop", unit).CombinedOutput(); err != nil {
		slog.Info("persistence: systemctl stop", "unit", unit, "err", err, "out", strings.TrimSpace(string(out)))
	}
}

func restorePlatform(rec Record) error {
	return errors.New("persistence restore: " + rec.Kind + " is a Windows revert")
}

// Unsigned: signatures are a Windows matter.
func Unsigned(string) bool { return false }

// Registry: the registry is a Windows matter.
func Registry(*Guard, *Vault, RegChange) {}
