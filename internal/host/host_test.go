package host

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestParsePressure(t *testing.T) {
	p, err := ParsePressure([]byte("some avg10=1.00 avg60=0.10 avg300=0.00 total=12345\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=678\n"))
	if err != nil || p != (Pressure{12345, 678}) {
		t.Errorf("got %+v, %v", p, err)
	}
	for _, bad := range []string{"", "some avg10=0.00", "some total=x", "full total=1"} {
		if _, err := ParsePressure([]byte(bad)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestParseNetstat(t *testing.T) {
	in := "TcpExt: SyncookiesSent ListenOverflows ListenDrops\nTcpExt: 1 42 43\nIpExt: InNoRoutes ListenOverflows\nIpExt: 7 8\n"
	if got := ParseNetstat([]byte(in[:78])); got.ListenOverflows != 42 {
		t.Errorf("got %d, want 42", got.ListenOverflows)
	}
}

func TestParseFDLimit(t *testing.T) {
	const head = "Limit                     Soft Limit           Hard Limit           Units     \n"
	if n := ParseFDLimit([]byte(head + "Max open files            1024                 524288               files     \n")); n != 1024 {
		t.Errorf("got %d, want the soft limit 1024", n)
	}
	if n := ParseFDLimit([]byte(head + "Max open files            unlimited            unlimited            files     \n")); n != 0 {
		t.Errorf("unlimited: got %d, want 0", n)
	}
}

func TestParseListeners(t *testing.T) {
	in := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:4A37 00000000:0000 0A 00000000:00000002 00:00000000 00000000     0        0 5551 1 0 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5552 1 0 100 0 0 10 0
   2: 0100007F:4A37 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 5553 1 0 100 0 0 10 0
`
	want := []Listener{{Port: 18999, Backlog: 2, Inode: "5551"}, {Port: 22, Any: true, Inode: "5552"}}
	if got := ParseListeners([]byte(in)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseOOM(t *testing.T) {
	rec := "6,1234,5678,-;oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,oom_memcg=/system.slice/a.service,task_memcg=/system.slice/a.service,task=worker,pid=42,uid=0\n SUBSYSTEM=x\n"
	k, ok := ParseOOM(rec)
	if !ok || k != (OOMKill{"/system.slice/a.service", "worker"}) {
		t.Errorf("got %+v, %v", k, ok)
	}
	if _, ok := ParseOOM("6,1,2,-;eth0: link up\n"); ok {
		t.Error("an unrelated record parsed as an OOM kill")
	}
}

func TestMountPathEscapes(t *testing.T) {
	m := parseMounts([]byte("/dev/sdb1 /mnt/my\\040disk ext4 rw,nosuid 0 0\n"))
	if len(m) != 1 || m[0].path != "/mnt/my disk" {
		t.Errorf("got %+v", m)
	}
}

func TestWorkloadStripsOnlyGeneratedSuffixes(t *testing.T) {
	for pod, want := range map[string]string{
		"busy-api-7d9f6c5b8d-x2x4z": "busy-api",
		"node-exporter-9k2lm":       "node-exporter",
		"postgres-0":                "postgres",
		"image-worker":              "image-worker",
		"checkout-queue":            "checkout-queue",
	} {
		if got := Workload(pod); got != want {
			t.Errorf("%s: got %s, want %s", pod, got, want)
		}
	}
}

func TestServiceName(t *testing.T) {
	f := FS{Proc: t.TempDir(), Cgroup: t.TempDir()}
	for cg, want := range map[string]string{
		"/":                               "host",
		"/system.slice/nginx.service":     "nginx.service",
		"/system.slice/a.service/workers": "a.service",
		"/system.slice/job@17.service":    "job@.service",
		"/user.slice/user-1000.slice":     "user-1000.slice",
	} {
		if got := f.Service(cg); got != want {
			t.Errorf("%s: got %s, want %s", cg, got, want)
		}
	}

	pod := "kubepods.slice/kubepods-pod1.slice/cri-abc.scope"
	write(t, filepath.Join(f.Cgroup, pod, "cgroup.procs"), "77\n78\n")
	write(t, filepath.Join(f.Proc, "77", "root", "etc", "hostname"), "busy-api-7d9f6c5b8d-x2x4z\n")
	if got := f.Service("/kubepods.slice/kubepods-pod1.slice"); got != "busy-api" {
		t.Errorf("pod: got %s, want busy-api", got)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSampleOfThisHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs Linux")
	}
	if _, err := os.Stat("/proc/pressure/cpu"); err != nil {
		t.Skip("kernel without PSI")
	}
	s, err := DefaultFS().Sample()
	if err != nil {
		t.Fatal(err)
	}
	if s.Mem.TotalKB == 0 || len(s.Cgroups) == 0 || s.Cgroups["/"].ID == 0 {
		t.Errorf("incomplete sample: mem %+v, %d cgroups", s.Mem, len(s.Cgroups))
	}
}

func FuzzParsers(f *testing.F) {
	f.Add("some avg10=0.00 total=1\nfull total=2\n")
	f.Add("6,1,2,-;oom-kill:task_memcg=/a,task=b,pid=1\n")
	f.Add("   0: 0100007F:4A37 00000000:0000 0A 0:2 00:0 0 0 0 5551\n")
	f.Add("/dev/sda1 /a\\040b ext4 rw 0 0\nTcpExt: A ListenOverflows\nTcpExt: 1\n")
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		_, _ = ParsePressure(b)
		ParseMeminfo(b)
		ParseNetstat(b)
		ParseKV(b)
		ParseIOStat(b)
		ParseFDLimit(b)
		parseMounts(b)
		for _, l := range ParseListeners(b) {
			if l.Port < 0 || l.Port > 65535 || l.Backlog < 0 {
				t.Errorf("impossible listener %+v", l)
			}
		}
		if k, ok := ParseOOM(s); ok && k.Cgroup == "" {
			t.Error("an OOM kill without a cgroup")
		}
	})
}
