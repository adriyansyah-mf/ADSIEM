package task

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// resolveSIEMIPs is every address of the server, comma separated for netsh's
// remoteip (loopback left out: netsh rejects ::1 and never filters it). All
// of them: allowing only the first left an isolated host unable to reach a
// server whose name also resolves to an address the agent dialled instead
// (IPv6 and IPv4, several A records), and so unable to be released.
func resolveSIEMIPs(serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	addrs := []string{host}
	if net.ParseIP(host) == nil {
		if addrs, err = net.LookupHost(host); err != nil || len(addrs) == 0 {
			return "", fmt.Errorf("cannot resolve %s", host)
		}
	}
	var out []string
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() {
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%s has no address to keep reachable", host)
	}
	return strings.Join(out, ","), nil
}
