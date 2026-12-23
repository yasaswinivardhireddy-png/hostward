package detect

import (
	"path"
	"testing"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/bpf"
	"github.com/yasaswinivardhireddy-png/hostward/internal/hist"
	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
)

type fakeLookup struct{ listeners []host.Listener }

func (fakeLookup) Service(cg string) string           { return path.Base(cg) }
func (f fakeLookup) Listeners() []host.Listener       { return f.listeners }
func (fakeLookup) SocketOwner(ino string) (int, bool) { return 7, ino == "99" }
func (fakeLookup) CgroupOf(pid int) string            { return "/system.slice/slow.service" }

const sec = 1_000_000 // µs

// window is a healthy two-second window on a 4-CPU host that tests then break.
func window() Window {
	mk := func(at time.Time) *host.Sample {
		return &host.Sample{At: at, CPUs: 4, Mem: host.Mem{TotalKB: 100, AvailableKB: 50},
			Pressure: map[string]host.Pressure{"cpu": {}, "memory": {}, "io": {}},
			Cgroups: map[string]host.Cgroup{
				"/": {Path: "/", ID: 1}, "/system.slice": {Path: "/system.slice", ID: 2},
				"/system.slice/a.service": {Path: "/system.slice/a.service", ID: 3},
				"/system.slice/b.service": {Path: "/system.slice/b.service", ID: 4},
			}}
	}
	t0 := time.Unix(1000, 0)
	return Window{Prev: mk(t0), Cur: mk(t0.Add(2 * time.Second))}
}

func setCgroup(s *host.Sample, p string, f func(*host.Cgroup)) {
	c := s.Cgroups[p]
	f(&c)
	s.Cgroups[p] = c
}

func only(t *testing.T, w Window, l Lookup) Finding {
	t.Helper()
	fs := Run(w, DefaultThresholds(), l)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	return fs[0]
}

func evidence(f Finding, name string) string {
	for _, e := range f.Evidence {
		if e.Name == name {
			return e.Value
		}
	}
	return ""
}

func TestHealthyHostHasNoFindings(t *testing.T) {
	if fs := Run(window(), DefaultThresholds(), fakeLookup{}); len(fs) != 0 {
		t.Errorf("got %+v", fs)
	}
}

func TestCPUContentionNamesCulpritAndVictim(t *testing.T) {
	w := window()
	w.Cur.Pressure["cpu"] = host.Pressure{Some: 1.9 * sec}
	setCgroup(w.Cur, "/", func(c *host.Cgroup) { c.UsageUsec = 8 * sec })
	setCgroup(w.Cur, "/system.slice", func(c *host.Cgroup) { c.UsageUsec = 8 * sec })
	setCgroup(w.Cur, "/system.slice/a.service", func(c *host.Cgroup) { c.UsageUsec = 7 * sec })
	setCgroup(w.Cur, "/system.slice/b.service", func(c *host.Cgroup) { c.UsageUsec = 1 * sec })
	w.Lat = bpf.Latencies{RunQueue: map[uint64]hist.Hist{3: {14: 100}, 4: {13: 100}, 2: {20: 1}}}
	f := only(t, w, fakeLookup{})
	if f.Kind != CPUContention || f.Service != "a.service" {
		t.Errorf("got %s on %s", f.Kind, f.Service)
	}
	if v := evidence(f, "worst_victim_cgroup"); v != "/system.slice/b.service" {
		t.Errorf("victim %q, want b.service: not the culprit, nor a cgroup with one wakeup", v)
	}
}

func TestQuotaIsNotReportedAsContention(t *testing.T) {
	w := window()
	w.Cur.Pressure["cpu"] = host.Pressure{Some: 1.9 * sec} // throttled tasks count as waiting
	setCgroup(w.Cur, "/", func(c *host.Cgroup) { c.UsageUsec = 0.5 * sec })
	for _, p := range []string{"/system.slice", "/system.slice/a.service"} {
		setCgroup(w.Cur, p, func(c *host.Cgroup) { c.Periods, c.Throttled = 20, 19 })
	}
	f := only(t, w, fakeLookup{})
	if f.Kind != CPUThrottled || f.Target != "/system.slice/a.service" {
		t.Errorf("got %s on %s, want the throttled child only", f.Kind, f.Target)
	}
}

func TestSiblingWithCommonPrefixIsNotAChild(t *testing.T) {
	w := window()
	for _, p := range []string{"/system.slice/a", "/system.slice/a-b", "/system.slice/a/c"} {
		w.Cur.Cgroups[p] = host.Cgroup{Path: p, Periods: 20, Throttled: 20}
	}
	fs := Run(w, DefaultThresholds(), fakeLookup{})
	if len(fs) != 2 || fs[0].Target != "/system.slice/a-b" || fs[1].Target != "/system.slice/a/c" {
		t.Errorf("got %+v, want a-b and a/c", fs)
	}
}

func TestListenOverflowNamesTheSlowServer(t *testing.T) {
	w := window()
	w.Cur.TCP.ListenOverflows = 12
	f := only(t, w, fakeLookup{[]host.Listener{{Port: 22}, {Port: 8080, Backlog: 129, Inode: "99"}}})
	if f.Target != "tcp:8080" || f.Service != "slow.service" {
		t.Errorf("got %s on %s", f.Target, f.Service)
	}
}

func TestDiskFindingPredictsWhenFull(t *testing.T) {
	w := window()
	w.Prev.Mounts = []host.Mount{{Path: "/data", Used: 90 << 20, Free: 10 << 20, UsedPct: 90}}
	w.Cur.Mounts = []host.Mount{{Path: "/data", Used: 92 << 20, Free: 8 << 20, UsedPct: 92}}
	if f := only(t, w, fakeLookup{}); evidence(f, "full_in") != "8s" {
		t.Errorf("full_in = %q, want 8s at 1 MB/s", evidence(f, "full_in"))
	}
}

func TestOneFindingPerServiceForFDs(t *testing.T) {
	w := window()
	w.Cur.Procs = []host.Proc{
		{PID: 1, Comm: "w1", Cgroup: "/a.service", FDs: 900, FDLimit: 1024},
		{PID: 2, Comm: "w2", Cgroup: "/a.service", FDs: 1000, FDLimit: 1024},
		{PID: 3, Comm: "db", Cgroup: "/db.service", FDs: 5000, FDLimit: 0},
	}
	if f := only(t, w, fakeLookup{}); evidence(f, "process") != "w2" {
		t.Errorf("got %+v, want the worst process w2", f)
	}
}

func TestTrackerIgnoresBlipsAndDoesNotFlap(t *testing.T) {
	tr := Tracker{Host: "h", T: Thresholds{OpenAfter: 3, CloseAfter: 3}}
	now := time.Unix(0, 0)
	bad := []Finding{{Kind: CPUThrottled, Target: "/a", Value: 50}}
	step := func(fs []Finding) []*Incident { now = now.Add(2 * time.Second); return tr.Update(now, fs) }

	for i, fs := range [][]Finding{bad, bad, nil, bad, bad} {
		if c := step(fs); len(c) != 0 {
			t.Fatalf("step %d: opened on a blip", i)
		}
	}
	c := step(bad)
	if len(c) != 1 || c[0].Rev != 1 || !c[0].OpenedAt.Equal(time.Unix(8, 0)) {
		t.Fatalf("want an incident dated from the first bad sample, got %+v", c)
	}
	for _, fs := range [][]Finding{nil, nil, bad, nil, nil} {
		if c := step(fs); len(c) != 0 {
			t.Fatal("changed while the finding came and went")
		}
	}
	if c := step(nil); len(c) != 1 || c[0].Open() || c[0].Rev != 2 {
		t.Fatalf("want it closed, got %+v", c)
	}
	if n := len(tr.OpenIncidents()); n != 0 {
		t.Errorf("%d still open", n)
	}
}

func TestStrayDropDoesNotOpenAnIncident(t *testing.T) {
	w := window()
	w.Cur.TCP.ListenOverflows = 1
	tr := Tracker{T: DefaultThresholds()}
	if c := tr.Update(w.Cur.At, Run(w, tr.T, fakeLookup{})); len(c) != 0 {
		t.Errorf("got %+v", c[0])
	}
}

func TestOOMKillOpensAtOnce(t *testing.T) {
	w := window()
	w.Cur.OOMKills = []host.OOMKill{{Cgroup: "/system.slice/gone.service", Task: "x"}, {Cgroup: "/system.slice/gone.service", Task: "y"}}
	tr := Tracker{T: DefaultThresholds()}
	c := tr.Update(w.Cur.At, Run(w, tr.T, fakeLookup{}))
	if len(c) != 1 || c[0].Service != "gone.service" || c[0].Peak != 2 {
		t.Errorf("got %+v", c)
	}
}
