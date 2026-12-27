package main

import (
	"testing"

	"github.com/siem-platform/agent/internal/credguard"
	"github.com/siem-platform/agent/internal/devcontrol"
)

type memReg map[string]uint32

func (m memReg) Get(key, name string) (uint32, bool, error) {
	v, ok := m[key+`\`+name]
	return v, ok, nil
}

func (m memReg) Set(key, name string, v uint32, present bool) error {
	if present {
		m[key+`\`+name] = v
	} else {
		delete(m, key+`\`+name)
	}
	return nil
}

type memCG map[string]credguard.Value

func (m memCG) Get(key, name string) (credguard.Value, error) { return m[key+`\`+name], nil }
func (m memCG) Set(key, name string, v credguard.Value) error {
	if v.Present {
		m[key+`\`+name] = v
	} else {
		delete(m, key+`\`+name)
	}
	return nil
}

// Uninstalling runs the cleanup: USB disks and phones are no longer
// blocked and the credential settings are as the agent found them.
func TestRestorePoliciesUndoesDeviceAndCredentialSettings(t *testing.T) {
	dir := t.TempDir()
	dev, cg := memReg{}, memCG{}
	(&devcontrol.Policies{Store: dev, StatePath: dir + "/devcontrol.json"}).
		Apply(devcontrol.Settings{USB: "read_only", Portable: "block"})
	(&credguard.Guard{Store: cg, StatePath: dir + "/credguard.json",
		Probe: func() credguard.Env { return credguard.Env{Build: 22631, VBSRunning: true} }}).Apply(credguard.ModeEnforce)
	if len(dev) == 0 || len(cg) == 0 {
		t.Fatalf("setup: dev %v cg %v", dev, cg)
	}
	restorePolicies(dir, dev, cg)
	if len(dev) != 0 {
		t.Fatalf("device policy left: %v", dev)
	}
	if len(cg) != 0 {
		t.Fatalf("credential settings left: %v", cg)
	}
}
