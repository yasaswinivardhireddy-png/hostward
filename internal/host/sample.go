// Package host reads the state of a Linux host from procfs and cgroup v2.
package host

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// FS says where the host's filesystems are mounted. In a container they are
// host paths mounted somewhere else, for example /host/proc.
type FS struct {
	Proc   string
	Cgroup string
	Root   string // prefix for host paths such as mount points
}

func DefaultFS() FS { return FS{Proc: "/proc", Cgroup: "/sys/fs/cgroup", Root: "/"} }

// Sample is one reading. Counters are cumulative; detectors compare two samples.
type Sample struct {
	At       time.Time
	CPUs     int
	Pressure map[string]Pressure // cpu, memory, io
	Mem      Mem
	TCP      TCP
	Mounts   []Mount
	Cgroups  map[string]Cgroup // by path, "/" is the root
	Procs    []Proc
	OOMKills []OOMKill // since the previous sample; filled in by the agent
}

type Cgroup struct {
	Path         string
	ID           uint64 // inode of the directory; the kernel uses it as the cgroup id
	UsageUsec    uint64
	Periods      uint64
	Throttled    uint64
	MemStallUsec uint64
	IOBytes      uint64
}

type Mount struct {
	Path    string
	UsedPct float64
	Used    uint64
	Free    uint64
}

type Proc struct {
	PID     int
	Comm    string
	Cgroup  string
	FDs     int
	FDLimit int
}

const maxCgroups = 5000

func (f FS) Sample() (*Sample, error) {
	s := &Sample{At: time.Now(), CPUs: runtime.NumCPU(), Pressure: map[string]Pressure{}, Cgroups: map[string]Cgroup{}}
	for _, r := range []string{"cpu", "memory", "io"} {
		b, err := os.ReadFile(filepath.Join(f.Proc, "pressure", r))
		if err != nil {
			return nil, err
		}
		if s.Pressure[r], err = ParsePressure(b); err != nil {
			return nil, err
		}
	}
	b, err := os.ReadFile(filepath.Join(f.Proc, "meminfo"))
	if err != nil {
		return nil, err
	}
	s.Mem = ParseMeminfo(b)
	// Per-network-namespace files: PID 1's view is the host's even from a container.
	b, err = os.ReadFile(filepath.Join(f.Proc, "1", "net", "netstat"))
	if err == nil {
		s.TCP = ParseNetstat(b)
	}
	if b, err := os.ReadFile(filepath.Join(f.Proc, "1", "mounts")); err == nil {
		s.Mounts = f.mounts(b)
	}
	f.cgroups(s)
	f.procs(s)
	return s, nil
}

// cgroups reads what it can: cgroups come and go while we walk.
func (f FS) cgroups(s *Sample) {
	_ = filepath.WalkDir(f.Cgroup, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if len(s.Cgroups) >= maxCgroups {
			return fs.SkipAll
		}
		rel, _ := filepath.Rel(f.Cgroup, p)
		cg := Cgroup{Path: path.Join("/", filepath.ToSlash(rel)), ID: inode(p)}
		if b, err := os.ReadFile(filepath.Join(p, "cpu.stat")); err == nil {
			kv := ParseKV(b)
			cg.UsageUsec, cg.Periods, cg.Throttled = kv["usage_usec"], kv["nr_periods"], kv["nr_throttled"]
		}
		if b, err := os.ReadFile(filepath.Join(p, "memory.pressure")); err == nil {
			if pr, err := ParsePressure(b); err == nil {
				cg.MemStallUsec = pr.Some
			}
		}
		if b, err := os.ReadFile(filepath.Join(p, "io.stat")); err == nil {
			cg.IOBytes = ParseIOStat(b)
		}
		s.Cgroups[cg.Path] = cg
		return nil
	})
}

// Reading a process's limits costs a syscall per process, so skip those that are
// nowhere near any realistic limit.
const minInterestingFDs = 64

func (f FS) procs(s *Sample) {
	entries, err := os.ReadDir(f.Proc)
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(f.Proc, e.Name())
		n := countFDs(filepath.Join(dir, "fd"))
		if n < minInterestingFDs {
			continue
		}
		p := Proc{PID: pid, FDs: n}
		if b, err := os.ReadFile(filepath.Join(dir, "limits")); err == nil {
			p.FDLimit = ParseFDLimit(b)
		}
		if b, err := os.ReadFile(filepath.Join(dir, "comm")); err == nil {
			p.Comm = strings.TrimSpace(string(b))
		}
		p.Cgroup = f.CgroupOf(pid)
		s.Procs = append(s.Procs, p)
	}
}

// CgroupOf returns the cgroup v2 path of a process, or "" if it is gone.
func (f FS) CgroupOf(pid int) string {
	b, err := os.ReadFile(filepath.Join(f.Proc, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(b)) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			return p
		}
	}
	return ""
}

// Since Linux 6.2, stat on /proc/<pid>/fd reports the number of open files as
// the size, which avoids listing the directory.
func countFDs(dir string) int {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0
	}
	if n := fi.Size(); n > 0 && runtime.GOOS == "linux" && strings.HasPrefix(dir, "/") {
		if inProcfs(dir) {
			return int(n)
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return 0
	}
	defer d.Close()
	names, _ := d.Readdirnames(-1)
	return len(names)
}
