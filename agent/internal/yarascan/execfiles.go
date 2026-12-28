package yarascan

import (
	"fmt"
	"os"
	"path"
	"strings"
)

// ExecFile is one file to scan when a Linux process starts: Path is the
// name it is reported under, Via where its bytes are read (ScanExec).
type ExecFile struct {
	Path string
	Via  string
}

// ExecFiles is what to scan when process pid started image (the name execve
// was given, as the eBPF exec event reports it). /proc/<pid>/exe is what the
// kernel runs: image itself, or for a script its interpreter (#!/bin/bash).
// Each file is scanned under its own name: reading the interpreter under
// the script's name reported Zimbra's control scripts as malware with
// bash's bytes, and uploaded the scripts as the samples (2026-12-28).
func ExecFiles(pid uint32, image string) []ExecFile {
	procExe := fmt.Sprintf("/proc/%d/exe", pid)
	exe, _ := os.Readlink(procExe)
	cwd, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	return execFiles(image, cwd, procExe, exe, sameFile)
}

func sameFile(a, b string) bool {
	sa, err := os.Stat(a)
	if err != nil {
		return false
	}
	sb, err := os.Stat(b)
	return err == nil && os.SameFile(sa, sb)
}

// execFiles: exe is where procExe links ("" when the process is gone);
// same reports whether two names are one file.
func execFiles(image, cwd, procExe, exe string, same func(a, b string) bool) []ExecFile {
	if image != "" && !path.IsAbs(image) && cwd != "" {
		image = path.Join(cwd, image)
	}
	switch {
	case exe == "":
		// the process is gone: the image is all there is
		return []ExecFile{{image, image}}
	case strings.HasSuffix(exe, " (deleted)") || same(image, procExe):
		// the program itself, read through the process (it may have
		// deleted itself)
		return []ExecFile{{image, procExe}}
	}
	return []ExecFile{{image, image}, {exe, procExe}}
}
