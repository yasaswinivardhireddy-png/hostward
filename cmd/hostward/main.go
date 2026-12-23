// Command hostward finds, fixes and tracks problems on Linux hosts.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/agent"
	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/config"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
	"github.com/yasaswinivardhireddy-png/hostward/internal/remedy"
	"github.com/yasaswinivardhireddy-png/hostward/internal/triage"
)

const usage = `usage: hostward <command> [flags]

  agent       watch this host, fix known problems, report to the server
  server      collect reports from the fleet
  check       check this host against the compliance baseline, once
  incidents   list incidents
  recurring   rank the problems that keep coming back
  compliance  show the fleet's compliance score and failing checks
  explain     explain one incident
  loadtest    simulate many agents against a server

The server and the agents share a secret in HOSTWARD_TOKEN.
Run "hostward <command> -h" for flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "hostward:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return flag.ErrHelp
	}
	cmds := map[string]func(context.Context, []string, io.Writer) error{
		"agent": runAgent, "server": runServer, "check": runCheck, "incidents": runIncidents,
		"recurring": runRecurring, "compliance": runCompliance, "explain": runExplain, "loadtest": runLoadtest,
	}
	cmd, ok := cmds[args[0]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
	return cmd(ctx, args[1:], out)
}

func logger() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

func token() (string, error) {
	t := os.Getenv("HOSTWARD_TOKEN")
	if len(t) < 16 {
		return "", errors.New("set HOSTWARD_TOKEN to a shared secret of at least 16 characters")
	}
	return t, nil
}

func hostname(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	return os.Hostname()
}

type hostFlags struct {
	config, name string
	fs           host.FS
}

func addHostFlags(f *flag.FlagSet) *hostFlags {
	h := &hostFlags{fs: host.DefaultFS()}
	f.StringVar(&h.config, "config", "", "YAML file with thresholds, runbooks and the compliance baseline")
	f.StringVar(&h.name, "host", "", "name to report (default: the hostname)")
	f.StringVar(&h.fs.Proc, "proc", h.fs.Proc, "where the host's /proc is mounted")
	f.StringVar(&h.fs.Cgroup, "cgroup", h.fs.Cgroup, "where the host's cgroup v2 tree is mounted")
	f.StringVar(&h.fs.Root, "root", h.fs.Root, "where the host's root filesystem is mounted")
	return h
}

func runAgent(ctx context.Context, args []string, _ io.Writer) error {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	h := addHostFlags(f)
	server := f.String("server", "", "fleet server URL (default: only log)")
	apply := f.Bool("apply", false, "carry out runbooks instead of only reporting what they would do")
	noBPF := f.Bool("no-ebpf", false, "do not load the eBPF programs")
	kmsg := f.String("kmsg", "/dev/kmsg", "kernel log to watch for OOM kills")
	if err := f.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(h.config)
	if err != nil {
		return err
	}
	name, err := hostname(h.name)
	if err != nil {
		return err
	}
	a := &agent.Agent{Host: name, FS: h.fs, Kmsg: *kmsg, Interval: cfg.Interval, CheckEvery: cfg.CheckEvery,
		Thresholds: cfg.Thresholds, Policy: cfg.Compliance, DisableProbe: *noBPF, Log: logger(),
		Remedies: &remedy.Engine{Runbooks: cfg.Runbooks, Apply: *apply, Do: remedy.Do}}
	if *server != "" {
		t, err := token()
		if err != nil {
			return err
		}
		a.Client = agent.New(*server, t, name)
		a.Remedies.Leases = a.Client
	}
	return a.Run(ctx)
}

func runServer(ctx context.Context, args []string, _ io.Writer) error {
	f := flag.NewFlagSet("server", flag.ContinueOnError)
	addr := f.String("listen", "127.0.0.1:8480", "address to listen on")
	db := f.String("db", "hostward.db", "database file")
	parallel := f.Int("max-parallel", 1, "hosts that may run the same runbook at once")
	inflight := f.Int("max-inflight", 512, "reports handled at once before new ones are refused")
	retention := f.Duration("retention", 30*24*time.Hour, "how long to keep closed incidents")
	if err := f.Parse(args); err != nil {
		return err
	}
	t, err := token()
	if err != nil {
		return err
	}
	store, err := fleet.OpenStore(*db)
	if err != nil {
		return err
	}
	defer store.Close()
	log := logger()
	s := fleet.NewServer(store, fleet.Options{Token: t, MaxParallel: *parallel, MaxInflight: *inflight,
		HostDownAfter: 45 * time.Second, IncidentRetention: *retention}, log)
	go s.Run(ctx)
	srv := &http.Server{Addr: *addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("listening", "addr", *addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Finish requests in progress before the store closes.
	grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(grace)
}

func runCheck(_ context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("check", flag.ContinueOnError)
	h := addHostFlags(f)
	fix := f.Bool("fix", false, "correct the checks marked fix: true")
	asJSON := f.Bool("json", false, "print JSON")
	min := f.Float64("min-score", 0, "fail if the score is lower")
	if err := f.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(h.config)
	if err != nil {
		return err
	}
	if len(cfg.Compliance.Checks) == 0 {
		return errors.New("the config has no compliance checks")
	}
	name, err := hostname(h.name)
	if err != nil {
		return err
	}
	r := cfg.Compliance.Run(h.fs, name, time.Now(), *fix)
	if *asJSON {
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
	} else {
		printReport(out, r)
	}
	if r.Score < *min {
		return fmt.Errorf("score %.0f is below %.0f", r.Score, *min)
	}
	return nil
}

func printReport(out io.Writer, r comply.Report) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "STATUS\tCHECK\tGOT\tWANT")
	for _, c := range r.Results {
		status := string(c.Status)
		if c.Fixed {
			status = "fixed"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", status, c.ID, c.Got, c.Want)
	}
	w.Flush()
	fmt.Fprintf(out, "score %.0f\n", r.Score)
}

type apiFlags struct {
	server string
	json   bool
}

func (a *apiFlags) get(ctx context.Context, path string, q url.Values, v any) error {
	t, err := token()
	if err != nil {
		return err
	}
	return agent.New(a.server, t, "").Get(ctx, path, q, v)
}

func addAPIFlags(f *flag.FlagSet) *apiFlags {
	a := &apiFlags{}
	f.StringVar(&a.server, "server", "http://127.0.0.1:8480", "fleet server URL")
	f.BoolVar(&a.json, "json", false, "print JSON")
	return a
}

func runIncidents(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("incidents", flag.ContinueOnError)
	a := addAPIFlags(f)
	state := f.String("state", "", "open or closed (default: both)")
	if err := f.Parse(args); err != nil {
		return err
	}
	var in []detect.Incident
	if err := a.get(ctx, "/v1/incidents", url.Values{"state": {*state}}, &in); err != nil {
		return err
	}
	if a.json {
		return json.NewEncoder(out).Encode(in)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tHOST\tKIND\tSERVICE\tLASTED\tREMEDY\tSUMMARY")
	for _, i := range in {
		lasted := "open"
		if i.ClosedAt != nil {
			lasted = i.ClosedAt.Sub(i.OpenedAt).Round(time.Second).String()
		}
		rem := "-"
		if i.Remedy != nil {
			rem = i.Remedy.Runbook + ": " + i.Remedy.Status
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", i.ID, i.Host, i.Kind, i.Service, lasted, rem, i.Summary)
	}
	return w.Flush()
}

func runRecurring(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("recurring", flag.ContinueOnError)
	a := addAPIFlags(f)
	window := f.Duration("window", 7*24*time.Hour, "how far back to look")
	if err := f.Parse(args); err != nil {
		return err
	}
	var rs []fleet.Recurring
	if err := a.get(ctx, "/v1/recurring", url.Values{"window": {window.String()}}, &rs); err != nil {
		return err
	}
	if a.json {
		return json.NewEncoder(out).Encode(rs)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "MINUTES\tTIMES\tHOSTS\tAUTO-FIXED\tKIND\tSERVICE")
	for _, r := range rs {
		fmt.Fprintf(w, "%.1f\t%d\t%d\t%d\t%s\t%s\n", r.Minutes, r.Occurrences, r.Hosts, r.AutoFixed, r.Kind, r.Service)
	}
	return w.Flush()
}

func runCompliance(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("compliance", flag.ContinueOnError)
	a := addAPIFlags(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	var s fleet.ComplianceSummary
	if err := a.get(ctx, "/v1/compliance", nil, &s); err != nil {
		return err
	}
	if a.json {
		return json.NewEncoder(out).Encode(s)
	}
	fmt.Fprintf(out, "score %.0f, %d of %d hosts compliant\n", s.Score, s.Compliant, s.Hosts)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, c := range s.Failing {
		fmt.Fprintf(w, "%d hosts\t%s\t%s\n", len(c.Hosts), c.ID, c.Title)
	}
	return w.Flush()
}

func runExplain(ctx context.Context, args []string, out io.Writer) error {
	f := flag.NewFlagSet("explain", flag.ContinueOnError)
	a := addAPIFlags(f)
	id := f.String("id", "", "incident id (default: the latest)")
	model := f.String("model", os.Getenv("HOSTWARD_MODEL"), "model name (default: rules only)")
	modelURL := f.String("model-url", "https://api.openai.com/v1", "OpenAI-compatible API; the key is read from HOSTWARD_MODEL_KEY")
	if err := f.Parse(args); err != nil {
		return err
	}
	var in []detect.Incident
	if err := a.get(ctx, "/v1/incidents", url.Values{"id": {*id}}, &in); err != nil {
		return err
	}
	if len(in) == 0 {
		return errors.New("no such incident")
	}
	var m *triage.Model
	if *model != "" {
		m = &triage.Model{URL: *modelURL, Key: os.Getenv("HOSTWARD_MODEL_KEY"), Name: *model}
	}
	e := triage.Explain(ctx, m, in[0])
	if a.json {
		return json.NewEncoder(out).Encode(e)
	}
	fmt.Fprintf(out, "%s on %s: %s\n\nCause (%s): %s\n", in[0].Kind, in[0].Host, in[0].Summary, e.Source, e.Cause)
	if e.Note != "" {
		fmt.Fprintf(out, "(%s)\n", e.Note)
	}
	fmt.Fprintln(out, "\nEvidence:")
	for _, ev := range in[0].Evidence {
		fmt.Fprintf(out, "  %s = %s\n", ev.Name, ev.Value)
	}
	fmt.Fprintln(out, "\nNext steps:")
	for _, s := range e.Steps {
		fmt.Fprintf(out, "  - %s\n", s)
	}
	return nil
}
