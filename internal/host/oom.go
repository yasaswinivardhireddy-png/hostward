package host

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
)

// OOMKill is one process killed by the kernel for lack of memory.
type OOMKill struct {
	Cgroup string
	Task   string
}

// OOMWatcher follows the kernel log. The oom_kill counters in memory.events are
// not enough: systemd removes a unit's cgroup as soon as its last process is
// killed, usually before the next sample could read them.
type OOMWatcher struct {
	mu    sync.Mutex
	kills []OOMKill
	f     *os.File
}

func WatchOOM(kmsg string) (*OOMWatcher, error) {
	f, err := os.Open(kmsg)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil { // only new messages
		f.Close()
		return nil, err
	}
	w := &OOMWatcher{f: f}
	go w.run()
	return w, nil
}

func (w *OOMWatcher) run() {
	// Each read returns exactly one record, so the buffer must fit the largest.
	buf := make([]byte, 16<<10)
	for {
		n, err := w.f.Read(buf)
		if errors.Is(err, syscall.EPIPE) {
			continue // the ring buffer overwrote records we had not read yet
		}
		if err != nil {
			return
		}
		if k, ok := ParseOOM(string(buf[:n])); ok {
			w.mu.Lock()
			w.kills = append(w.kills, k)
			w.mu.Unlock()
		}
	}
}

// Drain returns the kills since the last call.
func (w *OOMWatcher) Drain() []OOMKill {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	k := w.kills
	w.kills = nil
	return k
}

func (w *OOMWatcher) Close() error { return w.f.Close() }

// ParseOOM reads the summary line the kernel logs for every kill:
//
//	oom-kill:constraint=CONSTRAINT_MEMCG,...,task_memcg=/system.slice/a.service,task=a,pid=42,uid=0
func ParseOOM(record string) (OOMKill, bool) {
	line, _, _ := strings.Cut(record, "\n")
	_, rest, ok := strings.Cut(strings.TrimSpace(line), "oom-kill:")
	if !ok {
		return OOMKill{}, false
	}
	var k OOMKill
	for _, f := range strings.Split(rest, ",") {
		key, v, _ := strings.Cut(f, "=")
		switch key {
		case "task_memcg":
			k.Cgroup = v
		case "task":
			k.Task = v
		}
	}
	return k, k.Cgroup != ""
}
