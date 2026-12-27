//go:build !linux && !windows

package webblock

import (
	"crypto/tls"
	"testing"
)

func e2eSkipUnlessPrivileged(t *testing.T) {
	t.Skip("web protection end-to-end is Linux and Windows only")
}
func e2eTLSConfig(t *testing.T) *tls.Config     { return &tls.Config{} }
func e2eAssertTrustGone(t *testing.T, _ []byte) {}
func e2eRequireRedirect(t *testing.T)           {}
func e2eWildcardBusy() string                   { return "" }
func e2eAssertWildcardBindable(t *testing.T)    {}
func e2eAssertRedirectGone(t *testing.T)        {}
