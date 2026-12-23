// Package detect turns samples into findings, and findings into incidents.
package detect

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/bpf"
	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
)

type Kind string

const (
	CPUContention  Kind = "cpu_contention"
	CPUThrottled   Kind = "cpu_throttled"
	MemoryPressure Kind = "memory_pressure"
	OOMKill        Kind = "oom_kill"
	IOSaturation   Kind = "io_saturation"
	DiskFilling    Kind = "disk_filling"
	FDExhaustion   Kind = "fd_exhaustion"
	ListenOverflow Kind = "listen_overflow"
)

type Evidence struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Finding is one detector firing on one sample.
type Finding struct {
	Kind     Kind
	Target   string // what is affected: a cgroup, a mount, "host"
	Service  string // the workload responsible, comparable across hosts
	Summary  string
	Value    float64
	Evidence []Evidence
}

type Thresholds struct {
	CPUPressurePct    float64 `yaml:"cpu_pressure_pct"`
	ThrottledPct      float64 `yaml:"throttled_pct"`
	MemoryPressurePct float64 `yaml:"memory_pressure_pct"`
	IOPressurePct     float64 `yaml:"io_pressure_pct"`
	DiskUsedPct       float64 `yaml:"disk_used_pct"`
	FDUsedPct         float64 `yaml:"fd_used_pct"`
	OpenAfter         int     `yaml:"open_after"`  // consecutive samples before an incident opens
	CloseAfter        int     `yaml:"close_after"` // consecutive clean samples before it closes
}

func DefaultThresholds() Thresholds {
	return Thresholds{
		CPUPressurePct: 60, ThrottledPct: 25, MemoryPressurePct: 20, IOPressurePct: 40,
		DiskUsedPct: 90, FDUsedPct: 80, OpenAfter: 3, CloseAfter: 5,
	}
}

// Window is two consecutive samples and the eBPF latencies recorded in between.
type Window struct {
	Prev, Cur *host.Sample
	Lat       bpf.Latencies
}

// Lookup answers questions that are too expensive to ask on every sample.
type Lookup interface {
	Service(cgroup string) string
	Listeners() []host.Listener
	SocketOwner(inode string) (int, bool)
	CgroupOf(pid int) string
}

// Run returns every finding in the window.
func Run(w Window, t Thresholds, l Lookup) []Finding {
	elapsed := float64(w.Cur.At.Sub(w.Prev.At).Microseconds())
	if elapsed <= 0 {
		return nil
	}
	d := detector{w, t, l, elapsed}
	var out []Finding
	for _, f := range []func() []Finding{d.cpuContention, d.throttled, d.memory, d.oom, d.io, d.disk, d.fds, d.listen} {
		out = append(out, f()...)
	}
	return out
}

type detector struct {
	Window
	t       Thresholds
	l       Lookup
	elapsed float64 // microseconds
}

// pct is the share of the window covered by the growth of a microsecond counter.
func (d detector) pct(prev, cur uint64) float64 {
	return 100 * float64(delta(prev, cur)) / d.elapsed
}

func delta(prev, cur uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}

func (d detector) cpuContention() []Finding {
	p := d.pct(d.Prev.Pressure["cpu"].Some, d.Cur.Pressure["cpu"].Some)
	if p < d.t.CPUPressurePct {
		return nil
	}
	// Throttled tasks also count as CPU pressure. If the CPUs are not busy, a
	// quota is the cause, and the throttling detector reports it.
	const minBusyPct = 80
	if d.pct(d.Prev.Cgroups["/"].UsageUsec, d.Cur.Cgroups["/"].UsageUsec)/float64(d.Cur.CPUs) < minBusyPct {
		return nil
	}
	busiest, usec := d.top(func(c host.Cgroup) uint64 { return c.UsageUsec })
	svc := d.l.Service(busiest)
	f := Finding{
		Kind: CPUContention, Target: "host", Service: svc, Value: p,
		Summary: fmt.Sprintf("tasks waited for a CPU %.0f%% of the time; %s used the most CPU", p, svc),
		Evidence: []Evidence{
			{"cpu_pressure_some_pct", fmt.Sprintf("%.1f", p)},
			{"top_cpu_cgroup", busiest},
			{"top_cpu_cores", fmt.Sprintf("%.2f of %d", d.pct(0, usec)/100, d.Cur.CPUs)},
		},
	}
	if cg, p99 := d.worstRunQueue(busiest); cg != "" {
		f.Evidence = append(f.Evidence,
			Evidence{"worst_victim_cgroup", cg},
			Evidence{"worst_victim_run_queue_p99_us", fmt.Sprint(p99)})
	}
	return []Finding{f}
}

// worstRunQueue finds the cgroup, other than the culprit, whose tasks waited
// longest for a CPU. Too few wakeups make a p99 meaningless.
func (d detector) worstRunQueue(culprit string) (string, uint64) {
	const minWakeups = 20
	var worst string
	var most uint64
	for p, c := range d.Cur.Cgroups {
		h, ok := d.Lat.RunQueue[c.ID]
		if !ok || p == culprit || h.Count() < minWakeups {
			continue
		}
		if q := h.QuantileMicros(0.99); q > most || (q == most && p < worst) {
			worst, most = p, q
		}
	}
	return worst, most
}

func (d detector) throttled() []Finding {
	const minPeriods = 5
	return d.deepest(func(prev, cur host.Cgroup) (Finding, bool) {
		periods := delta(prev.Periods, cur.Periods)
		throttled := delta(prev.Throttled, cur.Throttled)
		if periods < minPeriods {
			return Finding{}, false
		}
		p := 100 * float64(throttled) / float64(periods)
		if p < d.t.ThrottledPct {
			return Finding{}, false
		}
		ev := []Evidence{
			{"throttled_periods", fmt.Sprintf("%d of %d", throttled, periods)},
			{"cpu_cores_used", fmt.Sprintf("%.2f", d.pct(prev.UsageUsec, cur.UsageUsec)/100)},
		}
		if h, ok := d.Lat.RunQueue[cur.ID]; ok {
			ev = append(ev, Evidence{"run_queue_p99_us", fmt.Sprint(h.QuantileMicros(0.99))})
		}
		return Finding{Kind: CPUThrottled, Value: p, Evidence: ev,
			Summary: fmt.Sprintf("%%s hit its CPU limit in %.0f%%%% of scheduling periods", p)}, true
	})
}

func (d detector) memory() []Finding {
	avail := 100 * float64(d.Cur.Mem.AvailableKB) / float64(max(d.Cur.Mem.TotalKB, 1))
	return d.deepest(func(prev, cur host.Cgroup) (Finding, bool) {
		p := d.pct(prev.MemStallUsec, cur.MemStallUsec)
		if cur.Path == "/" || p < d.t.MemoryPressurePct {
			return Finding{}, false
		}
		return Finding{Kind: MemoryPressure, Value: p,
			Summary: fmt.Sprintf("%%s stalled on memory reclaim %.0f%%%% of the time", p),
			Evidence: []Evidence{
				{"memory_pressure_some_pct", fmt.Sprintf("%.1f", p)},
				{"host_memory_available_pct", fmt.Sprintf("%.1f", avail)},
			}}, true
	})
}

func (d detector) oom() []Finding {
	kills := map[string][]string{}
	for _, k := range d.Cur.OOMKills {
		kills[k.Cgroup] = append(kills[k.Cgroup], k.Task)
	}
	var out []Finding
	for cg, tasks := range kills {
		svc := d.l.Service(cg)
		out = append(out, Finding{Kind: OOMKill, Target: cg, Service: svc, Value: float64(len(tasks)),
			Summary:  fmt.Sprintf("the kernel killed %d process(es) of %s for lack of memory", len(tasks), svc),
			Evidence: []Evidence{{"oom_kills", fmt.Sprint(len(tasks))}, {"killed_process", tasks[0]}}})
	}
	return out
}

func (d detector) io() []Finding {
	p := d.pct(d.Prev.Pressure["io"].Full, d.Cur.Pressure["io"].Full)
	if p < d.t.IOPressurePct {
		return nil
	}
	busiest, bytes := d.top(func(c host.Cgroup) uint64 { return c.IOBytes })
	svc := d.l.Service(busiest)
	f := Finding{
		Kind: IOSaturation, Target: "host", Service: svc, Value: p,
		Summary: fmt.Sprintf("every running task was stalled on disk I/O %.0f%% of the time; %s did the most I/O", p, svc),
		Evidence: []Evidence{
			{"io_pressure_full_pct", fmt.Sprintf("%.1f", p)},
			{"top_io_cgroup", busiest},
			{"top_io_mb_per_s", fmt.Sprintf("%.1f", float64(bytes)/d.elapsed)},
		},
	}
	disks := make([]string, 0, len(d.Lat.Block))
	for disk := range d.Lat.Block {
		disks = append(disks, disk)
	}
	sort.Strings(disks)
	for _, disk := range disks {
		f.Evidence = append(f.Evidence, Evidence{"disk_" + disk + "_p99_us", fmt.Sprint(d.Lat.Block[disk].QuantileMicros(0.99))})
	}
	return []Finding{f}
}

func (d detector) disk() []Finding {
	var out []Finding
	for _, m := range d.Cur.Mounts {
		if m.UsedPct < d.t.DiskUsedPct {
			continue
		}
		f := Finding{Kind: DiskFilling, Target: m.Path, Service: "mount:" + m.Path, Value: m.UsedPct,
			Summary:  fmt.Sprintf("%s is %.0f%% full", m.Path, m.UsedPct),
			Evidence: []Evidence{{"used_pct", fmt.Sprintf("%.1f", m.UsedPct)}, {"free_mb", fmt.Sprint(m.Free >> 20)}}}
		for _, prev := range d.Prev.Mounts {
			if prev.Path == m.Path && m.Used > prev.Used {
				perSec := float64(m.Used-prev.Used) / d.elapsed * 1e6
				f.Evidence = append(f.Evidence, Evidence{"full_in", (time.Duration(float64(m.Free)/perSec) * time.Second).String()})
			}
		}
		out = append(out, f)
	}
	return out
}

func (d detector) fds() []Finding {
	worst := map[string]host.Proc{} // by cgroup, so a forking service is one finding
	for _, p := range d.Cur.Procs {
		if p.FDLimit == 0 || fdPct(p) < d.t.FDUsedPct {
			continue
		}
		if w, ok := worst[p.Cgroup]; !ok || fdPct(p) > fdPct(w) {
			worst[p.Cgroup] = p
		}
	}
	var out []Finding
	for cg, p := range worst {
		out = append(out, Finding{Kind: FDExhaustion, Target: cg, Service: d.l.Service(cg), Value: fdPct(p),
			Summary:  fmt.Sprintf("%s has %d of %d file descriptors open", p.Comm, p.FDs, p.FDLimit),
			Evidence: []Evidence{{"process", p.Comm}, {"open_fds", fmt.Sprint(p.FDs)}, {"fd_limit", fmt.Sprint(p.FDLimit)}}})
	}
	return out
}

func fdPct(p host.Proc) float64 { return 100 * float64(p.FDs) / float64(p.FDLimit) }

func (d detector) listen() []Finding {
	n := delta(d.Prev.TCP.ListenOverflows, d.Cur.TCP.ListenOverflows)
	if n == 0 {
		return nil
	}
	f := Finding{Kind: ListenOverflow, Target: "host", Service: "host", Value: float64(n),
		Evidence: []Evidence{{"dropped_connections", fmt.Sprint(n)}}}
	// The counter is host-wide; the socket with the fullest accept queue is the likely one.
	var full host.Listener
	for _, s := range d.l.Listeners() {
		if s.Backlog > full.Backlog {
			full = s
		}
	}
	if full.Backlog > 0 {
		f.Target = fmt.Sprintf("tcp:%d", full.Port)
		f.Evidence = append(f.Evidence, Evidence{"port", fmt.Sprint(full.Port)}, Evidence{"accept_queue", fmt.Sprint(full.Backlog)})
		if pid, ok := d.l.SocketOwner(full.Inode); ok {
			f.Service = d.l.Service(d.l.CgroupOf(pid))
		}
	}
	f.Summary = fmt.Sprintf("%d connections dropped because %s was not accepting them fast enough", n, f.Service)
	return []Finding{f}
}

// top returns the cgroup with the largest growth of a counter. Parents include
// their children, so only cgroups without children are compared.
func (d detector) top(counter func(host.Cgroup) uint64) (string, uint64) {
	parents := map[string]bool{}
	for p := range d.Cur.Cgroups {
		if p != "/" {
			parents[path.Dir(p)] = true
		}
	}
	var best string
	var most uint64
	for p, cur := range d.Cur.Cgroups {
		if parents[p] {
			continue
		}
		prev := d.Prev.Cgroups[p] // zero if new: everything it counted is new
		if n := delta(counter(prev), counter(cur)); n > most || (n == most && n > 0 && p < best) {
			best, most = p, n
		}
	}
	return best, most
}

// deepest runs check on every cgroup and drops a match whose descendant also
// matched, since the parent only repeats what the child already says. Summaries
// contain one %s for the service name.
func (d detector) deepest(check func(prev, cur host.Cgroup) (Finding, bool)) []Finding {
	matched := map[string]Finding{}
	for p, cur := range d.Cur.Cgroups {
		if f, ok := check(d.Prev.Cgroups[p], cur); ok {
			f.Target = p
			matched[p] = f
		}
	}
	repeated := map[string]bool{}
	for p := range matched {
		for p != "/" {
			p = path.Dir(p)
			repeated[p] = true
		}
	}
	var out []Finding
	for p, f := range matched {
		if repeated[p] {
			continue
		}
		f.Service = d.l.Service(p)
		f.Summary = fmt.Sprintf(f.Summary, f.Service)
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return strings.Compare(out[i].Target, out[j].Target) < 0 })
	return out
}
