package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/agent"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
)

// runLoadtest plays the part of many agents. Each sends a report per interval,
// at its own offset; one report in ten opens or closes an incident, which is far
// more than a healthy fleet would.
func runLoadtest(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("loadtest", flag.ContinueOnError)
	server := f.String("server", "http://127.0.0.1:8480", "fleet server URL")
	hosts := f.Int("hosts", 5000, "agents to simulate")
	every := f.Duration("every", 10*time.Second, "time between reports of one agent")
	length := f.Duration("for", 30*time.Second, "how long to run")
	if err := f.Parse(args); err != nil {
		return err
	}
	t, err := token()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *length)
	defer cancel()
	pool := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 512, MaxConnsPerHost: 512}}

	var mu sync.Mutex
	var took []time.Duration
	var failed, sent int
	var wg sync.WaitGroup
	start := time.Now()
	for n := range *hosts {
		wg.Go(func() {
			name := fmt.Sprintf("load-%05d", n)
			c := agent.New(*server, t, name)
			c.HTTP = pool
			var open *detect.Incident
			wait := *every * time.Duration(n) / time.Duration(*hosts)
			for i := n; ; i++ {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				wait = *every
				r := fleet.Report{Host: name, EBPF: true}
				if i%10 == 0 {
					now := time.Now()
					if open == nil {
						open = &detect.Incident{ID: rand.Text(), Rev: 1, Host: name, Kind: detect.CPUThrottled,
							Target: "/system.slice/api.service", Service: fmt.Sprintf("api-%d.service", n%50), OpenedAt: now}
					} else {
						open.Rev, open.ClosedAt = 2, &now
					}
					r.Incidents = []detect.Incident{*open}
					if open.ClosedAt != nil {
						open = nil
					}
				}
				began := time.Now()
				err := c.Report(ctx, r)
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				sent++
				if err != nil {
					failed++
				} else {
					took = append(took, time.Since(began))
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(took) == 0 {
		return fmt.Errorf("no report succeeded (%d failed)", failed)
	}
	slices.Sort(took)
	q := func(p float64) time.Duration { return took[int(p*float64(len(took)-1))].Round(10 * time.Microsecond) }
	fmt.Fprintf(out, "%d hosts, %d reports, %d failed, %.0f reports/s, p50 %s, p99 %s, max %s\n",
		*hosts, sent, failed, float64(sent)/time.Since(start).Seconds(), q(0.5), q(0.99), q(1))
	if failed > 0 {
		return fmt.Errorf("%d reports failed", failed)
	}
	return nil
}
