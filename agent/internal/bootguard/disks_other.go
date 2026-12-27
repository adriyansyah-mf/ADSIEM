//go:build !windows && !linux

package bootguard

import "errors"

// Physical: no raw disk access on this OS.
type Physical struct{}

func (Physical) List() ([]string, error)          { return nil, errors.New("bootguard: unsupported OS") }
func (Physical) Read(string, int) ([]byte, error) { return nil, errors.New("bootguard: unsupported OS") }
func (Physical) Write(string, []byte) error       { return errors.New("bootguard: unsupported OS") }
