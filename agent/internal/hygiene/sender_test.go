package hygiene

import "testing"

func TestScanNowCoalescesRequests(t *testing.T) {
	for len(scanNow) > 0 { // another test may have left one pending
		<-scanNow
	}
	if !ScanNow() {
		t.Fatal("first request was not queued")
	}
	if ScanNow() {
		t.Fatal("a second request while one is pending must not queue another report")
	}
	<-scanNow // the sender picks it up
	if !ScanNow() {
		t.Fatal("a request after the report started must queue the next one")
	}
	<-scanNow
}
