//go:build !windows || !amd64

package memscan

import "context"

// Run does nothing here: AMSI and the user-mode ETW functions are Windows',
// and the debug-register layout read is amd64's.
func (s *TamperSweeper) Run(ctx context.Context) {
	s.init()
	<-ctx.Done()
}
