package fleet_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/agent"
	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
)

const token = "test-token-0123456789"

func start(t *testing.T, opt fleet.Options) (url string, store *fleet.Store) {
	t.Helper()
	store, err := fleet.OpenStore(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	opt.Token = token
	opt.MaxParallel = max(opt.MaxParallel, 1)
	opt.MaxInflight = max(opt.MaxInflight, 64)
	s := httptest.NewServer(fleet.NewServer(store, opt, slog.New(slog.DiscardHandler)).Handler())
	t.Cleanup(s.Close)
	return s.URL, store
}

func incident(id, host string, rev int) detect.Incident {
	return detect.Incident{ID: id, Rev: rev, Host: host, Kind: detect.OOMKill, Service: "api", Summary: "s", OpenedAt: time.Now().Add(-time.Minute)}
}

func TestResentAndLateReportsDoNotOverwrite(t *testing.T) {
	url, _ := start(t, fleet.Options{})
	c := agent.New(url, token, "h1")
	ctx := context.Background()
	closed := incident("a", "h1", 3)
	at := time.Now()
	closed.ClosedAt = &at
	for _, i := range []detect.Incident{incident("a", "h1", 1), closed, incident("a", "h1", 2), closed} {
		if err := c.Report(ctx, fleet.Report{Host: "h1", Incidents: []detect.Incident{i}}); err != nil {
			t.Fatal(err)
		}
	}
	var got []detect.Incident
	if err := c.Get(ctx, "/v1/incidents", nil, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rev != 3 || got[0].Open() {
		t.Errorf("got %+v, want one closed incident at rev 3", got)
	}
}

func TestRejectsBadRequests(t *testing.T) {
	url, _ := start(t, fleet.Options{})
	ctx := context.Background()
	status := func(token string, r fleet.Report) int {
		err := agent.New(url, token, "").Report(ctx, r)
		if e, ok := err.(*agent.Error); ok {
			return e.Status
		}
		return 0
	}
	if s := status("wrong", fleet.Report{Host: "h"}); s != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", s)
	}
	if s := status(token, fleet.Report{Host: "../h"}); s != http.StatusBadRequest {
		t.Errorf("bad host: %d", s)
	}
	if s := status(token, fleet.Report{Host: "h1", Incidents: []detect.Incident{incident("a", "h2", 1)}}); s != http.StatusBadRequest {
		t.Errorf("incident of another host: %d", s)
	}
}

func TestLeasesLimitParallelHosts(t *testing.T) {
	url, _ := start(t, fleet.Options{MaxParallel: 2})
	ctx := context.Background()
	var granted atomic.Int32
	var wg sync.WaitGroup
	for n := range 20 {
		wg.Go(func() {
			if agent.New(url, token, "h"+string(rune('a'+n))).Acquire(ctx, "rb") == nil {
				granted.Add(1)
			}
		})
	}
	wg.Wait()
	if granted.Load() != 2 {
		t.Errorf("%d hosts got a lease, want 2", granted.Load())
	}
}

func TestRepeatedFailuresStopRunbookFleetWide(t *testing.T) {
	_, s := start(t, fleet.Options{})
	now := time.Now()
	for _, h := range []string{"h1", "h2"} {
		if err := s.Acquire("rb", h, 1, now); err != nil {
			t.Fatal(err)
		}
		for range 2 { // the second release is a retry
			if err := s.Release("rb", h, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Acquire("rb", "h3", 1, now); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("got %v, want the runbook stopped", err)
	}
	if err := s.ResetRunbook("rb"); err != nil {
		t.Fatal(err)
	}
	if err := s.Acquire("rb", "h3", 1, now); err != nil {
		t.Errorf("after a reset: %v", err)
	}
	if err := s.Acquire("rb", "h4", 1, now.Add(time.Hour)); err != nil {
		t.Errorf("the lease of a dead host must expire: %v", err)
	}
}

func TestRecurringRanksByTimeLost(t *testing.T) {
	now := time.Now()
	mk := func(host, svc string, minutes int, status string) detect.Incident {
		end := now
		i := detect.Incident{Host: host, Kind: detect.OOMKill, Service: svc, OpenedAt: now.Add(-time.Duration(minutes) * time.Minute), ClosedAt: &end}
		if status != "" {
			i.Remedy = &detect.Remedy{Status: status}
		}
		return i
	}
	got := fleet.FindRecurring([]detect.Incident{
		mk("h1", "blip", 1, ""), mk("h2", "blip", 1, ""), mk("h3", "blip", 1, ""),
		mk("h1", "slow", 60, "verified"), mk("h1", "slow", 60, "failed"), mk("h1", "slow", 60, ""),
		mk("h1", "once", 600, ""),
	}, now)
	if len(got) != 2 || got[0].Service != "slow" || got[1].Service != "blip" {
		t.Fatalf("got %+v", got)
	}
	if g := got[0]; g.Occurrences != 3 || g.Hosts != 1 || g.AutoFixed != 1 || g.Minutes < 179 || g.Minutes > 181 {
		t.Errorf("got %+v", g)
	}
}

func TestComplianceSummaryAndMetrics(t *testing.T) {
	url, _ := start(t, fleet.Options{HostDownAfter: time.Minute})
	ctx := context.Background()
	for host, st := range map[string]comply.Status{"h1": comply.Pass, "h2": comply.Fail} {
		score := 0.0
		if st == comply.Pass {
			score = 100
		}
		r := fleet.Report{Host: host, Compliance: &comply.Report{At: time.Now(), Score: score, Results: []comply.Result{{ID: "aslr", Status: st}}}}
		if err := agent.New(url, token, host).Report(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	var s fleet.ComplianceSummary
	if err := agent.New(url, token, "").Get(ctx, "/v1/compliance", nil, &s); err != nil {
		t.Fatal(err)
	}
	if s.Score != 50 || s.Compliant != 1 || len(s.Failing) != 1 || s.Failing[0].Hosts[0] != "h2" || len(s.Trend) != 1 || s.Trend[0].Score != 50 {
		t.Errorf("got %+v", s)
	}
	resp, err := http.Get(url + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	if err := resp.Write(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hostward_compliance_score 50", `hostward_hosts{state="up"} 2`, `hostward_compliance_failing_hosts{check="aslr"} 1`} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

func TestDataSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	s, err := fleet.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport("h", []detect.Incident{incident("a", "h", 1)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Acquire("rb", "h", 1, time.Now()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = fleet.OpenStore(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if in, err := s.Incidents((*detect.Incident).Open); err != nil || len(in) != 1 {
		t.Errorf("got %d incidents, %v", len(in), err)
	}
	if err := s.Acquire("rb", "h2", 1, time.Now()); err == nil {
		t.Error("a restart must not forget a lease")
	}
}
