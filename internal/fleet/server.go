package fleet

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

// Report is what an agent sends every few seconds, mostly as a bare heartbeat.
type Report struct {
	Host       string            `json:"host"`
	EBPF       bool              `json:"ebpf"`
	Incidents  []detect.Incident `json:"incidents,omitempty"`
	Compliance *comply.Report    `json:"compliance,omitempty"`
}

type LeaseRequest struct {
	Host     string `json:"host"`
	Runbook  string `json:"runbook"`
	Verified bool   `json:"verified"` // for release
}

type HostStatus struct {
	Host     string    `json:"host"`
	LastSeen time.Time `json:"last_seen"`
	EBPF     bool      `json:"ebpf"`
	Up       bool      `json:"up"`
}

type Options struct {
	Token             string
	MaxParallel       int           // hosts running the same runbook at once
	MaxInflight       int           // reports being handled before the server sheds load
	HostDownAfter     time.Duration // without a heartbeat
	IncidentRetention time.Duration
}

type Server struct {
	store *Store
	opt   Options
	log   *slog.Logger
	slots chan struct{}

	// Heartbeats stay in memory: they are the bulk of the traffic, and after a
	// restart every live host is back within one interval.
	mu    sync.RWMutex
	hosts map[string]HostStatus

	reg     *prometheus.Registry
	reports *prometheus.CounterVec
	latency prometheus.Histogram
	opened  *prometheus.CounterVec
}

func NewServer(store *Store, opt Options, log *slog.Logger) *Server {
	s := &Server{store: store, opt: opt, log: log, slots: make(chan struct{}, opt.MaxInflight),
		hosts: map[string]HostStatus{}, reg: prometheus.NewRegistry()}
	s.reports = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "hostward_reports_total", Help: "Agent reports by result."}, []string{"result"})
	s.latency = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name: "hostward_report_seconds", Help: "Time to handle an agent report.",
		Buckets: prometheus.ExponentialBuckets(0.0001, 2, 16)})
	s.opened = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "hostward_incidents_opened_total", Help: "Incidents opened by kind."}, []string{"kind"})
	s.reg.MustRegister(s.reports, s.latency, s.opened, fleetCollector{s})
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.reg, promhttp.HandlerOpts{}))
	auth := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.authenticate(h)) }
	auth("POST /v1/reports", s.postReport)
	auth("GET /v1/hosts", s.getHosts)
	auth("GET /v1/incidents", s.getIncidents)
	auth("GET /v1/recurring", s.getRecurring)
	auth("GET /v1/compliance", s.getCompliance)
	auth("POST /v1/leases/acquire", s.acquire)
	auth("POST /v1/leases/release", s.release)
	auth("POST /v1/runbooks/{name}/reset", s.resetRunbook)
	return mux
}

// Run prunes old incidents until the context ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := s.store.Prune(time.Now().Add(-s.opt.IncidentRetention)); err != nil {
			s.log.Error("prune incidents", "err", err)
		} else if n > 0 {
			s.log.Info("pruned incidents", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	want := sha256.Sum256([]byte("Bearer " + s.opt.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var validHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

const maxBody = 1 << 20

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(v); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (s *Server) postReport(w http.ResponseWriter, r *http.Request) {
	// Refuse early instead of queueing: agents keep what they could not send and
	// retry with backoff, so shedding load loses nothing.
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.reports.WithLabelValues("shed").Inc()
		w.Header().Set("Retry-After", "2")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	start := time.Now()
	var rep Report
	if !readJSON(w, r, &rep) {
		s.reports.WithLabelValues("invalid").Inc()
		return
	}
	if err := rep.validate(); err != nil {
		s.reports.WithLabelValues("invalid").Inc()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.SaveReport(rep.Host, rep.Incidents, rep.Compliance); err != nil {
		s.log.Error("save report", "host", rep.Host, "err", err)
		s.reports.WithLabelValues("error").Inc()
		http.Error(w, "could not store the report", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	s.hosts[rep.Host] = HostStatus{Host: rep.Host, LastSeen: start, EBPF: rep.EBPF}
	s.mu.Unlock()
	for _, i := range rep.Incidents {
		if i.Rev == 1 {
			s.opened.WithLabelValues(string(i.Kind)).Inc()
			s.log.Warn("incident opened", "host", i.Host, "kind", i.Kind, "service", i.Service, "summary", i.Summary)
		}
	}
	s.reports.WithLabelValues("ok").Inc()
	s.latency.Observe(time.Since(start).Seconds())
	w.WriteHeader(http.StatusNoContent)
}

func (r *Report) validate() error {
	if !validHost.MatchString(r.Host) {
		return errors.New("bad host name")
	}
	for _, i := range r.Incidents {
		if i.ID == "" || i.Rev < 1 || i.Kind == "" || i.OpenedAt.IsZero() {
			return errors.New("incident needs an id, a rev, a kind and an opening time")
		}
		if i.Host != r.Host {
			return errors.New("an agent can only report incidents of its own host")
		}
	}
	return nil
}

func (s *Server) status(h HostStatus) HostStatus {
	h.Up = time.Since(h.LastSeen) < s.opt.HostDownAfter
	return h
}

func (s *Server) getHosts(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	out := make([]HostStatus, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, s.status(h))
	}
	s.mu.RUnlock()
	writeJSON(w, out)
}

func (s *Server) getIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	out, err := s.store.Incidents(func(i *detect.Incident) bool {
		return (q.Get("state") == "" || (q.Get("state") == "open") == i.Open()) &&
			(q.Get("host") == "" || q.Get("host") == i.Host) &&
			(q.Get("id") == "" || q.Get("id") == i.ID)
	})
	s.reply(w, out, err)
}

func (s *Server) getRecurring(w http.ResponseWriter, r *http.Request) {
	window := 7 * 24 * time.Hour
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			http.Error(w, "bad window", http.StatusBadRequest)
			return
		}
		window = d
	}
	now := time.Now()
	in, err := s.store.Incidents(func(i *detect.Incident) bool { return i.OpenedAt.After(now.Add(-window)) })
	s.reply(w, FindRecurring(in, now), err)
}

func (s *Server) getCompliance(w http.ResponseWriter, _ *http.Request) {
	hosts, days, err := s.store.Compliance()
	s.reply(w, Summarize(hosts, days), err)
}

func (s *Server) reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		s.log.Error("read store", "err", err)
		http.Error(w, "could not read the store", http.StatusInternalServerError)
		return
	}
	writeJSON(w, v)
}

func (s *Server) acquire(w http.ResponseWriter, r *http.Request) {
	var req LeaseRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !validHost.MatchString(req.Host) || req.Runbook == "" {
		http.Error(w, "needs a host and a runbook", http.StatusBadRequest)
		return
	}
	if err := s.store.Acquire(req.Runbook, req.Host, s.opt.MaxParallel, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	var req LeaseRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.store.Release(req.Runbook, req.Host, req.Verified); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !req.Verified {
		s.log.Error("remediation failed", "host", req.Host, "runbook", req.Runbook)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resetRunbook(w http.ResponseWriter, r *http.Request) {
	if err := s.store.ResetRunbook(r.PathValue("name")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fleetCollector computes fleet gauges when Prometheus asks for them.
type fleetCollector struct{ s *Server }

var (
	descHosts      = prometheus.NewDesc("hostward_hosts", "Hosts by state.", []string{"state"}, nil)
	descOpen       = prometheus.NewDesc("hostward_incidents_open", "Open incidents by kind.", []string{"kind"}, nil)
	descScore      = prometheus.NewDesc("hostward_compliance_score", "Mean compliance score, 0 to 100.", nil, nil)
	descNoncompl   = prometheus.NewDesc("hostward_compliance_failing_hosts", "Hosts failing a check.", []string{"check"}, nil)
	complianceDesc = []*prometheus.Desc{descHosts, descOpen, descScore, descNoncompl}
)

func (c fleetCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range complianceDesc {
		ch <- d
	}
}

func (c fleetCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	var up, down float64
	c.s.mu.RLock()
	for _, h := range c.s.hosts {
		if c.s.status(h).Up {
			up++
		} else {
			down++
		}
	}
	c.s.mu.RUnlock()
	gauge(descHosts, up, "up")
	gauge(descHosts, down, "down")

	open := map[detect.Kind]float64{}
	if in, err := c.s.store.Incidents((*detect.Incident).Open); err == nil {
		for _, i := range in {
			open[i.Kind]++
		}
	}
	for k, n := range open {
		gauge(descOpen, n, string(k))
	}
	if hosts, days, err := c.s.store.Compliance(); err == nil && len(hosts) > 0 {
		sum := Summarize(hosts, days)
		gauge(descScore, sum.Score)
		for _, f := range sum.Failing {
			gauge(descNoncompl, float64(len(f.Hosts)), strings.ToValidUTF8(f.ID, ""))
		}
	}
}
