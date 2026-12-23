package remedy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

type leases struct {
	deny     error
	released []bool
}

func (l *leases) Acquire(context.Context, string) error { return l.deny }
func (l *leases) Release(_ context.Context, _ string, ok bool) error {
	l.released = append(l.released, ok)
	return nil
}

type world struct {
	e    *Engine
	l    *leases
	runs int
	fail error
	now  time.Time
}

func newWorld(apply bool) *world {
	w := &world{l: &leases{}, now: time.Unix(0, 0)}
	w.e = &Engine{Apply: apply, Leases: w.l,
		Runbooks: []Runbook{{Name: "fix", Kind: detect.FDExhaustion, Service: "leaky*.service", Cooldown: time.Minute,
			MaxPerDay: 2, VerifyWithin: 30 * time.Second, Action: Action{Type: "restart_unit", Unit: "leaky.service"}}},
		Do: func(context.Context, Action) (string, error) { w.runs++; return "done", w.fail }}
	return w
}

func incident(service string) *detect.Incident {
	return &detect.Incident{ID: "i", Rev: 1, Kind: detect.FDExhaustion, Service: service}
}

func (w *world) step(after time.Duration, i *detect.Incident) string {
	w.now = w.now.Add(after)
	w.e.Step(context.Background(), w.now, []*detect.Incident{i})
	if i.Remedy == nil {
		return ""
	}
	return i.Remedy.Status
}

func closeIt(w *world, i *detect.Incident) { at := w.now; i.ClosedAt = &at }

func TestFixIsVerifiedWhenIncidentCloses(t *testing.T) {
	w, i := newWorld(true), incident("leaky.service")
	if s := w.step(0, i); s != StatusApplied || i.Rev != 2 {
		t.Fatalf("status %s, rev %d", s, i.Rev)
	}
	w.step(2*time.Second, i)
	if w.runs != 1 {
		t.Fatalf("ran %d times for one incident", w.runs)
	}
	closeIt(w, i)
	if s := w.step(2*time.Second, i); s != StatusVerified || len(w.l.released) != 1 || !w.l.released[0] {
		t.Errorf("status %s, released %v", s, w.l.released)
	}
}

func TestRunbookIsDisabledWhenItDoesNotHelp(t *testing.T) {
	w, i := newWorld(true), incident("leaky.service")
	w.step(0, i)
	if s := w.step(31*time.Second, i); s != StatusFailed || len(w.l.released) != 1 || w.l.released[0] {
		t.Fatalf("status %s, released %v", s, w.l.released)
	}
	if s := w.step(2*time.Hour, incident("leaky.service")); s != StatusBlocked || w.runs != 1 {
		t.Errorf("status %s after %d runs: a failed runbook must stay off", s, w.runs)
	}
}

func TestFailedActionDisablesRunbook(t *testing.T) {
	w := newWorld(true)
	w.fail = errors.New("no such unit")
	if s := w.step(0, incident("leaky.service")); s != StatusFailed {
		t.Errorf("status %s", s)
	}
	if s := w.step(time.Hour, incident("leaky.service")); s != StatusBlocked {
		t.Errorf("status %s", s)
	}
}

func TestCooldownAndDailyLimit(t *testing.T) {
	w := newWorld(true)
	want := []struct {
		after time.Duration
		s     string
	}{{0, StatusApplied}, {30 * time.Second, StatusBlocked}, {time.Minute, StatusApplied}, {time.Hour, StatusBlocked}, {24 * time.Hour, StatusApplied}}
	for n, tc := range want {
		i := incident("leaky.service")
		if s := w.step(tc.after, i); s != tc.s {
			t.Fatalf("step %d: status %s, want %s", n, s, tc.s)
		}
	}
}

func TestBlockedIncidentRunsOnceTheLimitLifts(t *testing.T) {
	w, i := newWorld(true), incident("leaky.service")
	w.l.deny = errors.New("1 other host(s) running it already")
	if s := w.step(0, i); s != StatusBlocked || w.runs != 0 {
		t.Fatalf("status %s, %d runs without a lease", s, w.runs)
	}
	rev := i.Rev
	w.step(2*time.Second, i)
	if i.Rev != rev {
		t.Error("an unchanged block must not produce an update per sample")
	}
	w.l.deny = nil
	if s := w.step(2*time.Second, i); s != StatusApplied {
		t.Errorf("status %s", s)
	}
}

func TestDryRunAndOtherServicesDoNothing(t *testing.T) {
	w := newWorld(false)
	if s := w.step(0, incident("leaky.service")); s != StatusDryRun || w.runs != 0 {
		t.Errorf("status %s, %d runs", s, w.runs)
	}
	if s := newWorld(true).step(0, incident("db.service")); s != "" {
		t.Errorf("acted on another service: %s", s)
	}
}

func TestDeleteFiles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for name, age := range map[string]time.Duration{"app.log.1": 1, "app.log.2": 48, "app.log.3": 72, "app.log.4": 96, "app.log": 99, "data.db": 99} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := now.Add(-age * time.Hour)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "app.log.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := os.Symlink(outside, filepath.Join(dir, "app.log.link")) == nil // not allowed for everyone on Windows

	a := Action{Type: "delete_files", Dir: filepath.ToSlash(dir), Match: "app.log.*", OlderThan: 24 * time.Hour, Keep: 2}
	n, _, err := deleteFiles(a, now)
	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v; want app.log.3 and app.log.4", n, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	want := 5
	if linked {
		want++
	}
	if len(left) != want {
		t.Errorf("left %v", left)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("followed a symlink out of the directory")
	}
	if _, _, err := deleteFiles(a, now); err == nil {
		t.Error("deleting nothing must count as a failed fix")
	}
}
