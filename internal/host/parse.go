package host

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Pressure holds the cumulative PSI stall times in microseconds. The kernel's
// 10-second averages lag, so detectors use the change in these totals instead.
type Pressure struct{ Some, Full uint64 }

func ParsePressure(b []byte) (Pressure, error) {
	var p Pressure
	seen := false
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		total, ok := strings.CutPrefix(f[len(f)-1], "total=")
		if !ok {
			return p, fmt.Errorf("pressure: no total in %q", line)
		}
		n, err := strconv.ParseUint(total, 10, 64)
		if err != nil {
			return p, fmt.Errorf("pressure: %w", err)
		}
		switch f[0] {
		case "some":
			p.Some, seen = n, true
		case "full":
			p.Full = n
		}
	}
	if !seen {
		return p, fmt.Errorf("pressure: no \"some\" line")
	}
	return p, nil
}

type Mem struct{ TotalKB, AvailableKB uint64 }

func ParseMeminfo(b []byte) Mem {
	var m Mem
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			m.TotalKB = n
		case "MemAvailable:":
			m.AvailableKB = n
		}
	}
	return m
}

type TCP struct{ ListenOverflows uint64 }

// ParseNetstat reads /proc/net/netstat, where each group is a line of names
// followed by a line of values.
func ParseNetstat(b []byte) TCP {
	var t TCP
	var names []string
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(names) == 0 || names[0] != f[0] {
			names = f
			continue
		}
		for i := 1; i < len(f) && i < len(names); i++ {
			if names[i] == "ListenOverflows" {
				t.ListenOverflows, _ = strconv.ParseUint(f[i], 10, 64)
			}
		}
		names = nil
	}
	return t
}

// ParseKV reads flat "key value" files such as cpu.stat.
func ParseKV(b []byte) map[string]uint64 {
	m := map[string]uint64{}
	for line := range strings.Lines(string(b)) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			m[k] = n
		}
	}
	return m
}

// ParseIOStat sums bytes read and written over all devices in io.stat.
func ParseIOStat(b []byte) uint64 {
	var sum uint64
	for _, f := range strings.Fields(string(b)) {
		k, v, _ := strings.Cut(f, "=")
		if k == "rbytes" || k == "wbytes" {
			n, _ := strconv.ParseUint(v, 10, 64)
			sum += n
		}
	}
	return sum
}

func ParseFDLimit(b []byte) int {
	for line := range strings.Lines(string(b)) {
		rest, ok := strings.CutPrefix(line, "Max open files")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			return 0
		}
		n, _ := strconv.Atoi(f[0]) // "unlimited" becomes 0: no limit to run into
		return n
	}
	return 0
}

type mountEntry struct{ path, fstype, options string }

func parseMounts(b []byte) []mountEntry {
	var out []mountEntry
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		out = append(out, mountEntry{unescape(f[1]), f[2], f[3]})
	}
	return out
}

// unescape undoes the octal escapes the kernel uses for spaces and tabs in paths.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				sb.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

var diskFilesystems = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true}

func (f FS) mounts(b []byte) []Mount {
	var out []Mount
	seen := map[string]bool{}
	for _, m := range parseMounts(b) {
		if !diskFilesystems[m.fstype] || seen[m.path] || strings.Contains(m.path, "/kubelet/") {
			continue
		}
		seen[m.path] = true
		used, free, ok := f.usage(m.path)
		if !ok || used+free == 0 {
			continue
		}
		out = append(out, Mount{Path: m.path, Used: used, Free: free, UsedPct: 100 * float64(used) / float64(used+free)})
	}
	return out
}

// Listener is a listening TCP socket from /proc/net/tcp or tcp6.
type Listener struct {
	Port    int
	Any     bool // bound to all addresses
	Backlog int  // connections waiting for accept()
	Inode   string
}

const stateListen = "0A"

func ParseListeners(b []byte) []Listener {
	var out []Listener
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != stateListen {
			continue
		}
		addr, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(addr)
		if err != nil {
			continue
		}
		// For a listening socket rx_queue is the current accept queue length.
		_, rx, _ := strings.Cut(f[4], ":")
		q, _ := strconv.ParseUint(rx, 16, 32)
		out = append(out, Listener{Port: int(p), Any: len(bytes.Trim(raw, "\x00")) == 0, Backlog: int(q), Inode: f[9]})
	}
	return out
}
