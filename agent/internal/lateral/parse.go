package lateral

import (
	"strconv"
	"strings"
)

// conn is an inbound connection from the sensors' lines.
type conn struct {
	remote []string // candidate remote addresses
	port   uint16   // the local port it reached
	pid    string
	image  string
}

// parse reads an inbound TCP connection: Linux netwatch accept lines and
// Windows ETW network lines (Sysmon 3 lookalike, Initiated=false).
func parse(logType, line string) (conn, bool) {
	switch logType {
	case "linux_network_accept":
		f := fields(line)
		if f["proto"] != "" && f["proto"] != "tcp" {
			return conn{}, false
		}
		p, err := strconv.Atoi(f["lport"])
		if err != nil || p <= 0 || p > 65535 {
			return conn{}, false
		}
		pid := f["tgid"]
		if pid == "" {
			pid = f["pid"]
		}
		return conn{remote: []string{f["src"], f["dst"]}, port: uint16(p), pid: pid, image: f["comm"]}, true
	case "windows_etw_network":
		f := fields(line)
		if f["Initiated"] != "false" || (f["Protocol"] != "" && f["Protocol"] != "tcp") {
			return conn{}, false
		}
		p, err := strconv.Atoi(f["DestinationPort"])
		if err != nil || p <= 0 || p > 65535 {
			return conn{}, false
		}
		return conn{remote: []string{f["SourceIp"]}, port: uint16(p), pid: f["ProcessId"], image: f["Image"]}, true
	}
	return conn{}, false
}

// fields parses key=value and key="value" pairs (inside quotes \" is a
// quote and \ a backslash).
func fields(line string) map[string]string {
	out := make(map[string]string, 16)
	i, n := 0, len(line)
	for i < n {
		for i < n && line[i] == ' ' {
			i++
		}
		start := i
		for i < n && line[i] != '=' && line[i] != ' ' {
			i++
		}
		if i >= n || line[i] != '=' {
			continue
		}
		key := line[start:i]
		i++
		var val string
		if i < n && line[i] == '"' {
			i++
			var b strings.Builder
			for i < n && line[i] != '"' {
				if line[i] == '\\' && i+1 < n && (line[i+1] == '"' || line[i+1] == '\\') {
					i++
				}
				b.WriteByte(line[i])
				i++
			}
			i++
			val = b.String()
		} else {
			s := i
			for i < n && line[i] != ' ' {
				i++
			}
			val = line[s:i]
		}
		out[key] = val
	}
	return out
}
