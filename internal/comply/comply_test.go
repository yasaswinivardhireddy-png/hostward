package comply

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
)

func fakeHost(t *testing.T, files map[string]string) host.FS {
	t.Helper()
	root := t.TempDir()
	for p, text := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return host.FS{Proc: filepath.Join(root, "proc"), Root: root}
}

func num(n int64) *int64 { return &n }

func TestChecks(t *testing.T) {
	f := fakeHost(t, map[string]string{
		"proc/sys/net/core/somaxconn":           "4096\n",
		"proc/sys/net/ipv4/ip_local_port_range": "32768\t60999\n",
		"proc/sys/kernel/osrelease":             "6.8.0-45-generic\n",
		"proc/1/mounts":                         "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n",
		"proc/1/net/tcp":                        "h\n0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 1\n1: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 0 0 2\n2: 0100007F:0CEA 00000000:0000 0A 0:0 0:0 0 0 0 3\n",
		"etc/ssh/sshd_config":                   "#PermitRootLogin yes\npermitrootlogin no\nPermitRootLogin yes\nMatch User x\n  X11Forwarding no\n",
	})
	for name, tc := range map[string]struct {
		c    Check
		want Status
	}{
		"sysctl in bounds":        {Check{Type: "sysctl", Key: "net.core.somaxconn", Min: num(4096)}, Pass},
		"sysctl out of bounds":    {Check{Type: "sysctl", Key: "net.core.somaxconn", Max: num(100)}, Fail},
		"sysctl with a list":      {Check{Type: "sysctl", Key: "net.ipv4.ip_local_port_range", Equals: "32768 60999"}, Pass},
		"sysctl missing":          {Check{Type: "sysctl", Key: "net.no.such", Equals: "1"}, Error},
		"kernel new enough":       {Check{Type: "kernel_min", Equals: "6.8"}, Pass},
		"6.10 is newer than 6.8":  {Check{Type: "kernel_min", Equals: "6.10"}, Fail},
		"first sshd value wins":   {Check{Type: "config_value", Path: "etc/ssh/sshd_config", Key: "PermitRootLogin", Equals: "no"}, Pass},
		"Match block is not read": {Check{Type: "config_value", Path: "etc/ssh/sshd_config", Key: "X11Forwarding", Equals: "no"}, Fail},
		"mount options present":   {Check{Type: "mount_option", Path: "/tmp", Options: []string{"nodev", "nosuid"}}, Pass},
		"mount option missing":    {Check{Type: "mount_option", Path: "/tmp", Options: []string{"noexec"}}, Fail},
		"unexpected open port":    {Check{Type: "listen_ports", Ports: []int{22}}, Fail},
		"loopback port is fine":   {Check{Type: "listen_ports", Ports: []int{22, 8080}}, Pass},
	} {
		t.Run(name, func(t *testing.T) {
			if r := tc.c.eval(f); r.Status != tc.want {
				t.Errorf("got %s (%s, want %s)", r.Status, r.Got, r.Want)
			}
		})
	}
}

func TestScoreWeightsFixesAndWaivers(t *testing.T) {
	f := fakeHost(t, map[string]string{"proc/sys/a/x": "0\n", "proc/sys/a/y": "0\n", "proc/sys/a/z": "1\n"})
	sys := func(id string, weight int, fix bool) Check {
		return Check{ID: id, Type: "sysctl", Key: "a." + id, Equals: "1", Weight: weight, Fix: fix}
	}
	p := Policy{Checks: []Check{sys("x", 2, true), sys("y", 1, false), sys("z", 1, false)},
		Waivers: []Waiver{{Check: "y", Host: "db-*", Until: "2026-06-30", Reason: "r"}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	during := time.Date(2026, 6, 30, 23, 0, 0, 0, time.UTC)
	if r := p.Run(f, "web-1", during, false); r.Score != 25 {
		t.Errorf("score %v, want 25: only z passes, 1 of 4", r.Score)
	}
	if r := p.Run(f, "db-1", during, true); r.Score != 100 || !r.Results[0].Fixed || r.Results[1].Status != Waived {
		t.Errorf("score %v, %+v; want x fixed and y waived on its last day", r.Score, r.Results)
	}
	if r := p.Run(f, "db-1", during.Add(2*time.Hour), false); r.Score != 75 {
		t.Errorf("score %v, want 75: the waiver expired", r.Score)
	}
}

func TestFileModeFixOnlyRemovesBits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX file modes")
	}
	f := fakeHost(t, map[string]string{"secret": "x"})
	p := Policy{Checks: []Check{{ID: "m", Type: "file_mode", Path: "secret", MaxMode: "0660", Weight: 1, Fix: true}}}
	if r := p.Run(f, "h", time.Now(), true); r.Score != 100 || r.Results[0].Got != "0640" {
		t.Errorf("got %+v, want 0644 reduced to 0640", r.Results[0])
	}
}
