package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Host isolation closes DNS (a DNS tunnel through the LAN resolver is C2
// all the same), so the server's name may stop resolving while the agent
// must keep talking to it: that is how it hears the command that releases
// the host. When a lookup fails, the dial falls back to the addresses the
// firewall guard last resolved for the server. TLS still verifies the
// certificate against the name in the URL: http.Transport takes the
// ServerName from the request, not from the address dialed.

// DialFallback returns addresses to try for host when its lookup fails
// (nil: none).
type DialFallback func(host string) []string

var dialFallback atomic.Pointer[DialFallback]

// SetDialFallback installs fb for every client in this process (nil removes it).
func SetDialFallback(fb DialFallback) {
	if fb == nil {
		dialFallback.Store(nil)
		return
	}
	dialFallback.Store(&fb)
}

var dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

func dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := dialer.DialContext(ctx, network, addr)
	if err == nil {
		return conn, nil
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return nil, err
	}
	fbp := dialFallback.Load()
	if fbp == nil {
		return nil, err
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		return nil, err
	}
	for _, ip := range (*fbp)(host) {
		if net.ParseIP(ip) == nil {
			continue
		}
		if c, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port)); derr == nil {
			return c, nil
		}
	}
	return nil, err
}

// transport is shared by every request the agent makes to the server: the
// default transport (proxy from the environment, HTTP/2, keep-alives) with
// the fallback dial.
var transport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = dialContext
	return t
}()

// streamClient has no overall timeout: requests bound by their context
// (package downloads, long posts).
var streamClient = &http.Client{Transport: transport}
