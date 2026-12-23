package host

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func (f FS) Listeners() []Listener {
	var out []Listener
	for _, name := range []string{"tcp", "tcp6"} {
		if b, err := os.ReadFile(filepath.Join(f.Proc, "1", "net", name)); err == nil {
			out = append(out, ParseListeners(b)...)
		}
	}
	return out
}

// SocketOwner finds the process holding a socket by its inode. It scans every
// process, so callers only use it once something is already wrong.
func (f FS) SocketOwner(inode string) (pid int, ok bool) {
	want := "socket:[" + inode + "]"
	links, _ := filepath.Glob(filepath.Join(f.Proc, "[0-9]*", "fd", "*"))
	for _, l := range links {
		if t, err := os.Readlink(l); err == nil && t == want {
			pid, err := strconv.Atoi(filepath.Base(filepath.Dir(filepath.Dir(l))))
			return pid, err == nil
		}
	}
	return 0, false
}

func (f FS) MountOptions(mount string) ([]string, bool) {
	b, err := os.ReadFile(filepath.Join(f.Proc, "1", "mounts"))
	if err != nil {
		return nil, false
	}
	var opts []string
	found := false
	for _, m := range parseMounts(b) {
		if m.path == mount { // the last mount on a path is the visible one
			opts, found = strings.Split(m.options, ","), true
		}
	}
	return opts, found
}

// Service names the workload that owns a cgroup, so the same problem can be
// matched across hosts: "nginx.service", or "payments-api" for a Kubernetes pod.
func (f FS) Service(cgroup string) string {
	if cgroup == "" || cgroup == "/" {
		return "host"
	}
	if strings.Contains(cgroup, "kubepods") {
		if name := f.podName(cgroup); name != "" {
			return Workload(name)
		}
	}
	parts := strings.Split(strings.Trim(cgroup, "/"), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.HasSuffix(parts[i], ".service") {
			return templateInstance.ReplaceAllString(parts[i], "@.service")
		}
	}
	return path.Base(cgroup)
}

var templateInstance = regexp.MustCompile(`@.*\.service$`)

// A pod's name is its hostname, which any of its processes can show us.
func (f FS) podName(cgroup string) string {
	var pid string
	_ = filepath.WalkDir(filepath.Join(f.Cgroup, filepath.FromSlash(cgroup)), func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if b, err := os.ReadFile(filepath.Join(p, "cgroup.procs")); err == nil {
			if first, _, _ := strings.Cut(string(b), "\n"); first != "" && first != "0" {
				pid = first
				return filepath.SkipAll
			}
		}
		return nil
	})
	if pid == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(f.Proc, pid, "root", "etc", "hostname"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Kubernetes builds generated names from this alphabet only, which keeps real
// words such as "-worker" from being cut off.
var (
	replicaSetPod = regexp.MustCompile(`-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}$`)
	generatedPod  = regexp.MustCompile(`-(?:[bcdfghjklmnpqrstvwxz2456789]{5}|\d+)$`)
)

// Workload strips the generated suffix from a pod name.
func Workload(pod string) string {
	if s := replicaSetPod.ReplaceAllString(pod, ""); s != pod {
		return s
	}
	return generatedPod.ReplaceAllString(pod, "")
}
