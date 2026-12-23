// Package remedy fixes known problems automatically, within limits that keep a
// wrong runbook from making an outage worse.
package remedy

import (
	"context"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

const (
	StatusDryRun   = "dry_run"  // would have acted
	StatusApplied  = "applied"  // acted, waiting to see the incident clear
	StatusVerified = "verified" // the incident cleared
	StatusFailed   = "failed"   // the action failed, or the incident did not clear: a human is needed
	StatusBlocked  = "blocked"  // a limit stopped it
)

// Runbook says what to do about one kind of incident on matching services.
type Runbook struct {
	Name         string        `yaml:"name"`
	Kind         detect.Kind   `yaml:"kind"`
	Service      string        `yaml:"service"` // glob on the incident's service
	Action       Action        `yaml:"action"`
	Cooldown     time.Duration `yaml:"cooldown"`
	MaxPerDay    int           `yaml:"max_per_day"`
	VerifyWithin time.Duration `yaml:"verify_within"`
}

func (r *Runbook) Validate() error {
	if r.Name == "" || r.Kind == "" || r.Service == "" {
		return errors.New("a runbook needs a name, a kind and a service pattern")
	}
	if _, err := path.Match(r.Service, "x"); err != nil {
		return fmt.Errorf("runbook %s: service pattern: %w", r.Name, err)
	}
	if r.Cooldown <= 0 {
		r.Cooldown = 10 * time.Minute
	}
	if r.MaxPerDay <= 0 {
		r.MaxPerDay = 3
	}
	if r.VerifyWithin <= 0 {
		r.VerifyWithin = 2 * time.Minute
	}
	if err := r.Action.validate(); err != nil {
		return fmt.Errorf("runbook %s: %w", r.Name, err)
	}
	return nil
}

// matches treats "/" in a mount path as an ordinary character.
func (r *Runbook) matches(i *detect.Incident) bool {
	ok, _ := path.Match(r.Service, i.Service)
	return r.Kind == i.Kind && (ok || r.Service == i.Service)
}

// Leaser limits how many hosts run the same runbook at once.
type Leaser interface {
	Acquire(ctx context.Context, runbook string) error
	Release(ctx context.Context, runbook string, verified bool) error
}

type Engine struct {
	Runbooks []Runbook
	Apply    bool // false: only report what would be done
	Leases   Leaser
	Do       func(context.Context, Action) (string, error)

	history map[string][]time.Time // by runbook
	tripped map[string]bool        // failed on this host; stays off until the agent restarts
}

// Step advances every incident and returns those whose remedy changed. It must
// also see incidents that just closed, to confirm that the fix worked.
func (e *Engine) Step(ctx context.Context, now time.Time, incidents []*detect.Incident) []*detect.Incident {
	if e.history == nil {
		e.history, e.tripped = map[string][]time.Time{}, map[string]bool{}
	}
	var changed []*detect.Incident
	for _, i := range incidents {
		if e.step(ctx, now, i) {
			i.Rev++
			changed = append(changed, i)
		}
	}
	return changed
}

func (e *Engine) step(ctx context.Context, now time.Time, i *detect.Incident) bool {
	if r := i.Remedy; r != nil && r.Status != StatusBlocked {
		return r.Status == StatusApplied && e.verify(ctx, now, i)
	}
	if !i.Open() {
		return false
	}
	for n := range e.Runbooks {
		if rb := &e.Runbooks[n]; rb.matches(i) {
			return e.start(ctx, now, i, rb)
		}
	}
	return false
}

func (e *Engine) start(ctx context.Context, now time.Time, i *detect.Incident, rb *Runbook) bool {
	set := func(status, detail string) bool {
		if i.Remedy != nil && i.Remedy.Status == status && i.Remedy.Detail == detail {
			return false
		}
		i.Remedy = &detect.Remedy{Runbook: rb.Name, Action: rb.Action.String(), Status: status, Detail: detail, At: now}
		return true
	}
	if why := e.limit(now, rb); why != "" {
		return set(StatusBlocked, why)
	}
	if !e.Apply {
		return set(StatusDryRun, "")
	}
	// Fail closed: without the server's agreement we cannot know how many other
	// hosts are doing the same thing.
	if e.Leases != nil {
		if err := e.Leases.Acquire(ctx, rb.Name); err != nil {
			return set(StatusBlocked, err.Error())
		}
	}
	e.history[rb.Name] = append(e.history[rb.Name], now)
	detail, err := e.Do(ctx, rb.Action)
	if err != nil {
		e.fail(ctx, rb.Name)
		return set(StatusFailed, err.Error())
	}
	return set(StatusApplied, detail)
}

func (e *Engine) verify(ctx context.Context, now time.Time, i *detect.Incident) bool {
	if !i.Open() {
		i.Remedy.Status = StatusVerified
		if e.Leases != nil {
			_ = e.Leases.Release(ctx, i.Remedy.Runbook, true) // it expires anyway
		}
		return true
	}
	for _, rb := range e.Runbooks {
		if rb.Name == i.Remedy.Runbook && now.Sub(i.Remedy.At) > rb.VerifyWithin {
			i.Remedy.Status = StatusFailed
			i.Remedy.Detail = fmt.Sprintf("still open %s after the fix", rb.VerifyWithin)
			e.fail(ctx, rb.Name)
			return true
		}
	}
	return false
}

func (e *Engine) fail(ctx context.Context, runbook string) {
	e.tripped[runbook] = true
	if e.Leases != nil {
		_ = e.Leases.Release(ctx, runbook, false)
	}
}

func (e *Engine) limit(now time.Time, rb *Runbook) string {
	if e.tripped[rb.Name] {
		return "disabled on this host after a failed run"
	}
	var today int
	for _, t := range e.history[rb.Name] {
		if now.Sub(t) < rb.Cooldown {
			return "in cooldown"
		}
		if now.Sub(t) < 24*time.Hour {
			today++
		}
	}
	if today >= rb.MaxPerDay {
		return fmt.Sprintf("already ran %d times in 24h", today)
	}
	return ""
}
