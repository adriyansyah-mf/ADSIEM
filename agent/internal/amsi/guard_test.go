package amsi

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeInst struct {
	mu        sync.Mutex
	installed bool
	missing   bool // someone deleted the registration
	err       error
	installs  int
}

func (f *fakeInst) isInstalled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.installed
}

func (f *fakeInst) Install() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	f.installs++
	changed := !f.installed || f.missing
	f.installed, f.missing = true, false
	return changed, nil
}

func (f *fakeInst) Uninstall() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.installed
	f.installed = false
	return was, nil
}

type rec struct {
	mu sync.Mutex
	l  []string
}

func (r *rec) push(lt, line string) {
	if lt != LogType {
		panic(lt)
	}
	r.mu.Lock()
	r.l = append(r.l, line)
	r.mu.Unlock()
}

func (r *rec) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.l...)
}

func (r *rec) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.l
	r.l = nil
	return l
}

func TestGuardRegistersServesAndRemoves(t *testing.T) {
	inst := &fakeInst{}
	var out rec
	serving := make(chan struct{}, 4)
	g := &Guard{Inst: inst, Push: out.push, Available: true,
		Serve: func(ctx context.Context) error { serving <- struct{}{}; <-ctx.Done(); return ctx.Err() }}
	ctx := context.Background()
	g.Apply(ctx, "on")
	<-serving
	if !inst.isInstalled() || len(out.snapshot()) != 1 || !strings.Contains(out.snapshot()[0], "event=amsi_provider action=registered") {
		t.Fatalf("on: %q", out.take())
	}
	out.take()
	g.Apply(ctx, "on") // the periodic check: nothing to do
	if l := out.take(); len(l) != 0 || g.serving() != true {
		t.Fatalf("repeat: %q", l)
	}
	// an administrator (or an attacker) deleted the registration
	inst.missing = true
	g.Apply(ctx, "on")
	if l := out.take(); len(l) != 1 || !strings.Contains(l[0], "action=reregistered") {
		t.Fatalf("tamper: %q", l)
	}
	g.Apply(ctx, "off")
	if l := out.take(); inst.isInstalled() || len(l) != 1 || !strings.Contains(l[0], "action=unregistered") || g.serving() {
		t.Fatalf("off: %q", l)
	}
	g.Apply(ctx, "off")
	if l := out.take(); len(l) != 0 {
		t.Fatalf("off again: %q", l)
	}
}

func TestGuardReportsSquattingAndRetries(t *testing.T) {
	inst := &fakeInst{}
	var out rec
	var calls int
	var mu sync.Mutex
	g := &Guard{Inst: inst, Push: out.push, Available: true, Serve: func(ctx context.Context) error {
		mu.Lock()
		calls++
		mu.Unlock()
		return ErrSquatted
	}}
	g.Apply(context.Background(), "on")
	deadline := time.Now().Add(2 * time.Second)
	for {
		l := strings.Join(out.snapshot(), "\n")
		if strings.Contains(l, "action=failed") && strings.Contains(l, "pipe name is held") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("lines: %q", out.take())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if g.serving() {
		t.Fatal("a server that failed is not serving")
	}
	// whoever holds the name would get every script: the provider is removed
	if inst.isInstalled() {
		t.Fatal("the provider stays registered while the pipe is squatted")
	}
	out.take()
	g.Apply(context.Background(), "on") // the next check starts it again
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	n := calls
	mu.Unlock()
	if n < 2 {
		t.Fatalf("serve calls = %d", n)
	}
	if inst.isInstalled() {
		t.Fatal("registered again while the pipe is still squatted")
	}
	// the squatter is gone: the server starts, and the registration comes
	// back on the check after it has kept running
	g.mu.Lock()
	g.Serve = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	g.mu.Unlock()
	g.Apply(context.Background(), "on")
	if inst.isInstalled() {
		t.Fatal("registered before the server proved it holds the name")
	}
	time.Sleep(20 * time.Millisecond)
	g.Apply(context.Background(), "on")
	if !inst.isInstalled() {
		t.Fatal("not registered once the server runs")
	}
	g.Apply(context.Background(), "off")
}

func TestGuardWithoutTheDLL(t *testing.T) {
	inst := &fakeInst{}
	var out rec
	g := &Guard{Inst: inst, Push: out.push, Serve: func(context.Context) error { return nil }}
	g.Apply(context.Background(), "on")
	g.Apply(context.Background(), "on")
	if l := out.take(); inst.isInstalled() || len(l) != 1 || !strings.Contains(l[0], "action=unavailable") {
		t.Fatalf("lines: %q", l)
	}
}

func TestGuardInstallFailureIsReportedOnce(t *testing.T) {
	inst := &fakeInst{err: errors.New("Access is denied.")}
	var out rec
	g := &Guard{Inst: inst, Push: out.push, Available: true, Serve: func(ctx context.Context) error { <-ctx.Done(); return nil }}
	g.Apply(context.Background(), "on")
	g.Apply(context.Background(), "on")
	if l := out.take(); len(l) != 1 || !strings.Contains(l[0], `action=failed mode=on error="Access is denied."`) {
		t.Fatalf("lines: %q", l)
	}
	g.Apply(context.Background(), "off")
}
