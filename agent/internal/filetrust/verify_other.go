//go:build !windows

package filetrust

// No OS trust store to check Authenticode against: the embedded signature's
// publisher is reported as unverified, and there is no Mark of the Web.
const canVerify = false

func verifyFile(string) (string, string) { return "", "" }

func readZone(string) (int, string, string) { return ZoneNone, "", "" }
