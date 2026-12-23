// Package agent runs on every host: sample, detect, remediate, report.
package agent

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/bpf"
	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
	"github.com/yasaswinivardhireddy-png/hostward/internal/remedy"
)

type Agent struct {
	Host         string
	FS           host.FS
	Kmsg         string
	Interval     time.Duration
	CheckEvery   time.Duration
	Thresholds   detect.Thresholds
	Policy       comply.Policy
	Remedies     *remedy.Engine
	Client       *Client // nil: only log
	DisableProbe bool
	Log          *slog.Logger

	out outbox
}

func (a *Agent) Run(ctx context.Context) error {
	var probe *bpf.Collector
	if !a.DisableProbe {
		p, err := bpf.Load()
		if err != nil {
			// Everything but the latency evidence still works without eBPF.
			a.Log.Warn("running without eBPF latency histograms", "err", err)
		} else {
			defer p.Close()
			probe = p
		}
	}
	oom, err := host.WatchOOM(a.Kmsg)
	if err != nil {
		a.Log.Warn("cannot watch for OOM kills", "err", err)
	} else {
		defer oom.Close()
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	if a.Client != nil {
		wg.Go(func() { a.send(ctx, probe != nil) })
	}
	if len(a.Policy.Checks) > 0 {
		wg.Go(func() { a.check(ctx) })
	}

	tracker := &detect.Tracker{Host: a.Host, T: a.Thresholds}
	prev, err := a.FS.Sample()
	if err != nil {
		return err
	}
	var prevLat bpf.Latencies
	if probe != nil {
		prevLat, _ = probe.Read()
	}
	tick := time.NewTicker(a.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		cur, err := a.FS.Sample()
		if err != nil {
			a.Log.Error("sample", "err", err)
			continue
		}
		cur.OOMKills = oom.Drain()
		w := detect.Window{Prev: prev, Cur: cur}
		if probe != nil {
			if lat, err := probe.Read(); err != nil {
				a.Log.Warn("read eBPF maps", "err", err)
			} else {
				w.Lat = lat.Since(prevLat)
				prevLat = lat
			}
		}
		a.handle(ctx, tracker, w)
		prev = cur
	}
}

func (a *Agent) handle(ctx context.Context, tracker *detect.Tracker, w detect.Window) {
	now := w.Cur.At
	changed := tracker.Update(now, detect.Run(w, a.Thresholds, a.FS))
	for _, i := range changed {
		switch {
		case !i.Open():
			a.Log.Info("incident closed", "id", i.ID, "kind", i.Kind, "service", i.Service)
		case i.Rev == 1:
			a.Log.Warn("incident opened", "id", i.ID, "kind", i.Kind, "service", i.Service, "summary", i.Summary)
		}
		// Queue before remediating, so the server hears about the problem even if
		// the fix takes this host down.
		a.out.put(*i)
	}
	if a.Remedies == nil {
		return
	}
	candidates := tracker.OpenIncidents()
	for _, i := range changed {
		if !i.Open() {
			candidates = append(candidates, i)
		}
	}
	for _, i := range a.Remedies.Step(ctx, now, candidates) {
		a.Log.Info("remedy", "id", i.ID, "runbook", i.Remedy.Runbook, "status", i.Remedy.Status, "detail", i.Remedy.Detail)
		a.out.put(*i)
	}
}

func (a *Agent) check(ctx context.Context) {
	for {
		r := a.Policy.Run(a.FS, a.Host, time.Now(), false)
		a.Log.Info("compliance", "score", r.Score)
		a.out.setCompliance(&r)
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.CheckEvery):
		}
	}
}

const (
	heartbeat  = 10 * time.Second
	maxBackoff = 2 * time.Minute
	batchSize  = 200
)

// send delivers changes at once and heartbeats otherwise. Jitter keeps a fleet
// that lost its server from coming back in lockstep.
func (a *Agent) send(ctx context.Context, ebpf bool) {
	wait := time.Duration(0)
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-a.out.wake(failures == 0):
		}
		batch, comp := a.out.take(batchSize)
		err := a.Client.Report(ctx, fleet.Report{Host: a.Host, EBPF: ebpf, Incidents: batch, Compliance: comp})
		var se *Error
		if err == nil || (errors.As(err, &se) && se.Permanent()) {
			if err != nil {
				a.Log.Error("server rejected a report; dropping it", "err", err)
			}
			failures = 0
			wait = jitter(heartbeat)
			continue
		}
		a.out.putBack(batch, comp)
		failures++
		wait = jitter(min(time.Second<<min(failures, 10), maxBackoff))
		a.Log.Warn("report failed; will retry", "err", err, "in", wait.Round(time.Millisecond))
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + rand.N(d)
}
