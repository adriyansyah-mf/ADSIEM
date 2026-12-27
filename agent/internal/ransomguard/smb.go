package ransomguard

import (
	"errors"
	"net"
	"sort"
	"strings"
)

// Ransomware on another computer encrypts this host's shares over SMB: the
// writes come from the SMB server inside System (PID 4), which cannot be
// killed. The guard then asks Windows who has the damaged files open
// (NetFileEnum), drops those users' SMB sessions (NetSessionDel) and blocks
// the clients' addresses, the way CryptoGuard stops remote encryption.

// openFile is a file an SMB client holds open on this host.
type openFile struct {
	Path string // local path, as the server sees it
	User string
}

// smbSession is one client session.
type smbSession struct {
	Client string // \\10.0.0.66 or \\HOSTNAME
	User   string
}

type smbAPI interface {
	openFiles() ([]openFile, error)
	sessions() ([]smbSession, error)
	dropSession(client, user string) error
}

var errNoRemoteWriter = errors.New("no SMB client holds the damaged files or their folder open")

// bareUser drops a DOMAIN\ prefix and folds case.
func bareUser(u string) string {
	if i := strings.LastIndexByte(u, '\\'); i >= 0 {
		u = u[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(u))
}

// winDir is the folder of a Windows path on any OS (filepath.Dir splits only the
// separators of the OS the agent runs on).
func winDir(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[:i]
	}
	return "."
}

func clientName(c string) string { return strings.TrimLeft(c, `\`) }

// stopRemote finds the SMB users writing the damaged paths (the files, or
// failing that their folders), drops their sessions and blocks the clients
// that are addresses. It returns what it did, for the detection line.
func stopRemote(api smbAPI, block func(ip string) error, paths []string) (string, error) {
	files, err := api.openFiles()
	if err != nil {
		return "", err
	}
	want, dirs := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		if p == "" {
			continue
		}
		want[strings.ToLower(p)] = true
		dirs[strings.ToLower(winDir(p))] = true
	}
	users := map[string]bool{}
	for _, f := range files {
		if want[strings.ToLower(f.Path)] {
			users[bareUser(f.User)] = true
		}
	}
	if len(users) == 0 { // the damaged file is closed: who works in that folder now
		for _, f := range files {
			if dirs[strings.ToLower(winDir(f.Path))] {
				users[bareUser(f.User)] = true
			}
		}
	}
	delete(users, "")
	if len(users) == 0 {
		return "", errNoRemoteWriter
	}
	ss, err := api.sessions()
	if err != nil {
		return "", err
	}
	var clients, blocked, errs []string
	for _, s := range ss {
		if !users[bareUser(s.User)] {
			continue
		}
		if err := api.dropSession(s.Client, s.User); err != nil {
			errs = append(errs, clientName(s.Client)+": "+err.Error())
		}
		c := clientName(s.Client)
		clients = append(clients, c)
		if ip := net.ParseIP(strings.Trim(c, "[]")); ip != nil && block != nil {
			if err := block(ip.String()); err != nil {
				errs = append(errs, "block "+ip.String()+": "+err.Error())
			} else {
				blocked = append(blocked, ip.String())
			}
		}
	}
	names := make([]string, 0, len(users))
	for u := range users {
		names = append(names, u)
	}
	sort.Strings(names)
	desc := "users=" + strings.Join(names, ",") + " clients=" + strings.Join(clients, ",")
	if len(blocked) > 0 {
		desc += " blocked=" + strings.Join(blocked, ",")
	}
	if len(errs) > 0 {
		return desc, errors.New(strings.Join(errs, "; "))
	}
	return desc, nil
}
