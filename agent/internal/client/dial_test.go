package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// An isolated host has no DNS: the client reaches the server at the
// addresses the guard last resolved.
func TestDialFallsBackToPinnedAddressesWhenDNSFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	base := "http://siem-server.invalid:" + port

	c := New(base, "t")
	SetDialFallback(nil)
	if resp, err := c.GetContext(context.Background(), "/x"); err == nil {
		resp.Body.Close()
		t.Fatal("without a fallback the unresolvable name must fail")
	}

	var asked string
	SetDialFallback(func(host string) []string { asked = host; return []string{"not-an-ip", "127.0.0.1"} })
	defer SetDialFallback(nil)
	resp, err := c.GetContext(context.Background(), "/x")
	if err != nil {
		t.Fatalf("fallback dial: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || asked != "siem-server.invalid" {
		t.Fatalf("status %d, fallback asked for %q", resp.StatusCode, asked)
	}
}

// A refused connection is not a DNS failure: no fallback, the error stands.
func TestDialFallbackOnlyForLookupFailures(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	called := false
	SetDialFallback(func(string) []string { called = true; return []string{"127.0.0.1"} })
	defer SetDialFallback(nil)
	if resp, err := New("http://"+addr, "").GetContext(context.Background(), "/"); err == nil {
		resp.Body.Close()
		t.Fatal("want a connection error")
	}
	if called {
		t.Fatal("fallback used for a non-DNS error")
	}
}
