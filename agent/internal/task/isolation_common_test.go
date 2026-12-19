package task

import "testing"

func TestResolveSIEMIPsKeepsEveryAddress(t *testing.T) {
	for url, want := range map[string]string{
		"https://192.0.2.10:8443":       "192.0.2.10",
		"https://[2001:db8::10]:8443/x": "2001:db8::10",
	} {
		if got, err := resolveSIEMIPs(url); err != nil || got != want {
			t.Fatalf("%s: %q %v, want %q", url, got, err, want)
		}
	}
	if got, err := resolveSIEMIPs("https://127.0.0.1"); err == nil {
		t.Fatalf("loopback only must fail, got %q", got)
	}
}
