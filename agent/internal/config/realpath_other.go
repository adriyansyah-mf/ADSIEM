//go:build !windows

package config

import "path/filepath"

func realPath(path string) (string, error) { return filepath.EvalSymlinks(path) }
