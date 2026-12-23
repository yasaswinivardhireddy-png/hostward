#!/usr/bin/env python3
"""End-to-end test: break a real Linux host in eight ways and check what Hostward does.

Needs root, systemd and cgroup v2. Usage: sudo scripts/e2e.py [--rounds N]
Exits non-zero if any expectation fails. Results also go to e2e-results.json.
"""

import argparse
import contextlib
import glob
import json
import os
import pathlib
import signal
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
WORK = pathlib.Path("/var/tmp/hostward-e2e")
LOGS = pathlib.Path("/mnt/hostward-logs")
SERVER = "http://127.0.0.1:8480"
TOKEN = "end-to-end-test-token"
ENV = {**os.environ, "HOSTWARD_TOKEN": TOKEN}
CPUS = os.cpu_count()

# name, incident kind, service blamed, systemd properties, faultgen arguments
FAULTS = [
    ("throttle", "cpu_throttled", None, ["CPUQuota=20%"], ["spin"]),
    ("cpu", "cpu_contention", None, [], ["-n", str(4 * CPUS), "spin"]),
    ("memory", "memory_pressure", None, ["MemoryHigh=64M", "MemorySwapMax=0"], ["-n", "256", "memory"]),
    ("oom", "oom_kill", None, ["MemoryMax=64M", "MemorySwapMax=0"], ["-n", "256", "memory"]),
    ("io", "io_saturation", None, [f"IOWriteBandwidthMax={WORK} 1M"], ["-n", "64", "-dir", str(WORK), "write"]),
    ("disk", "disk_filling", f"mount:{LOGS}", [], ["-n", "200", "-dir", str(LOGS), "logs"]),
    ("fds", "fd_exhaustion", None, ["LimitNOFILE=256"], ["-n", "240", "-marker", str(WORK / "leaked"), "leakfd"]),
    ("accept", "listen_overflow", None, [], ["-n", "64", "noaccept"]),
]
REMEDIED = {"disk", "fds"}

CONFIG = f"""
interval: 2s
runbooks:
  - name: delete-rotated-logs
    kind: disk_filling
    service: "mount:{LOGS}"
    action: {{type: delete_files, dir: {LOGS}, match: "app.log.*", keep: 1}}
    cooldown: 1s
    max_per_day: 100
  - name: restart-leaky-service
    kind: fd_exhaustion
    service: fault-fds.service
    action: {{type: restart_unit, unit: fault-fds.service}}
    cooldown: 1s
    max_per_day: 100
compliance:
  checks:
    - {{id: syn-cookies, title: SYN cookies are on, type: sysctl, key: net.ipv4.tcp_syncookies, equals: "1", fix: true}}
    - {{id: no-redirects, title: ICMP redirects are ignored, type: sysctl, key: net.ipv4.conf.all.accept_redirects, equals: "0", fix: true}}
    - {{id: somaxconn, title: Listen backlog is large enough, type: sysctl, key: net.core.somaxconn, min: 4096, fix: true}}
    - {{id: app-config-mode, title: App config is not world-readable, type: file_mode, path: {WORK}/app.conf, max_mode: "0640", fix: true}}
"""

failures = []


def expect(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        failures.append(what)


def sh(*cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, text=True, capture_output=True, **kw)


def api(path, **query):
    url = SERVER + path + ("?" + urllib.parse.urlencode(query) if query else "")
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def wait_for(what, seconds, poll=0.1):
    deadline = time.time() + seconds
    while time.time() < deadline:
        with contextlib.suppress(OSError):
            if (v := what()) is not None:
                return v
        time.sleep(poll)
    return None


def start_server():
    log = open(WORK / "server.log", "a")
    p = subprocess.Popen([BIN / "hostward", "server", "-db", WORK / "hostward.db"], env=ENV, stderr=log)
    wait_for(lambda: urllib.request.urlopen(SERVER + "/healthz", timeout=1).status, 10)
    return p


def inject(name, props, args):
    unit = f"fault-{name}.service"
    flags = [f for p in props for f in ("-p", p)]
    sh("systemd-run", "--unit", unit, "--collect", *flags, BIN / "faultgen", *args)
    return unit


def stop(name):
    sh("systemctl", "stop", f"fault-{name}.service", check=False)
    sh("systemctl", "reset-failed", f"fault-{name}.service", check=False)


def find(kind, service, seen):
    for i in api("/v1/incidents"):
        if i["id"] not in seen and i["kind"] == kind and i["service"] == service:
            return i
    return None


def run_fault(name, kind, service, props, args, known):
    """Injects one fault and returns its incident, once closed, and the detection time."""
    service = service or f"fault-{name}.service"
    (WORK / "leaked").unlink(missing_ok=True)
    started = time.time()
    inject(name, props, args)
    inc = wait_for(lambda: find(kind, service, known), 45)
    took = time.time() - started
    if inc is None:
        stop(name)
        return None, None
    fixed = name in REMEDIED
    if not fixed:
        stop(name)

    def closed():
        i = api("/v1/incidents", id=inc["id"])[0]
        done = "closed_at" in i and (not fixed or i.get("remedy", {}).get("status") != "applied")
        return i if done else None

    final = wait_for(closed, 60)
    stop(name)
    for f in LOGS.glob("app.log.*"):
        f.unlink()
    return final or inc, took


def cpu_seconds(pid):
    f = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


def rss_mb(pid):
    for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024


def bpf_stats(pid):
    """Time spent in, and runs of, the agent's eBPF programs."""
    ns = runs = 0
    for path in glob.glob(f"/proc/{pid}/fdinfo/*"):
        kv = dict(l.split(":", 1) for l in pathlib.Path(path).read_text().splitlines() if ":" in l)
        if "prog_type" in kv:
            ns += int(kv["run_time_ns"])
            runs += int(kv["run_cnt"])
    return ns, runs


def compliance():
    (WORK / "app.conf").write_text("secret\n")
    (WORK / "app.conf").chmod(0o644)
    sh("sysctl", "-w", "net.ipv4.tcp_syncookies=0", "net.core.somaxconn=128")
    check = [BIN / "hostward", "check", "-config", WORK / "config.yaml", "-json"]
    before = json.loads(sh(*check).stdout)["score"]
    after = json.loads(sh(*check, "-fix").stdout)["score"]
    syn = sh("sysctl", "-n", "net.ipv4.tcp_syncookies").stdout.strip()
    expect(before <= 25 and after == 100 and syn == "1", f"compliance: score {before:.0f} before --fix, {after:.0f} after")
    return {"before": before, "after": after}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--quiet", type=int, default=60, help="seconds to watch the healthy host first")
    opt = ap.parse_args()

    sh("rm", "-rf", WORK)
    WORK.mkdir(parents=True)
    LOGS.mkdir(exist_ok=True)
    (WORK / "config.yaml").write_text(CONFIG)
    sh("truncate", "-s", "128M", WORK / "disk.img")
    sh("mkfs.ext4", "-q", WORK / "disk.img")
    sh("mount", "-o", "loop", WORK / "disk.img", LOGS)
    sh("sysctl", "-w", "kernel.bpf_stats_enabled=1")
    results = {"cpus": CPUS, "kernel": os.uname().release, "compliance": compliance()}

    server = start_server()
    agent_log = open(WORK / "agent.log", "w")
    agent = subprocess.Popen(
        [BIN / "hostward", "agent", "-config", WORK / "config.yaml", "-server", SERVER, "-host", "e2e", "-apply"],
        env=ENV, stderr=agent_log)
    try:
        host = wait_for(lambda: next(iter(api("/v1/hosts")), None), 20)
        expect(host is not None and host["ebpf"], "the agent reports in, with its eBPF programs loaded")

        time.sleep(10)  # let start-up noise settle
        cpu0, (ns0, runs0), t0 = cpu_seconds(agent.pid), bpf_stats(agent.pid), time.time()
        time.sleep(opt.quiet)
        elapsed = time.time() - t0
        ns1, runs1 = bpf_stats(agent.pid)
        results["overhead"] = {
            "agent_cpu_pct_of_one_core": round(100 * (cpu_seconds(agent.pid) - cpu0) / elapsed, 2),
            "agent_rss_mb": round(rss_mb(agent.pid), 1),
            "ebpf_cpu_pct_of_one_core": round(100 * (ns1 - ns0) / 1e9 / elapsed, 3),
            "ebpf_ns_per_event": round((ns1 - ns0) / max(runs1 - runs0, 1)),
        }
        print("overhead", results["overhead"], flush=True)
        false_alarms = api("/v1/incidents")
        expect(not false_alarms, f"no incident on a healthy host in {opt.quiet} s"
               + "".join(f"; got {i['kind']} on {i['service']}: {i['summary']} {i['evidence']}" for i in false_alarms))

        known, times, per_fault, extra = {i["id"] for i in false_alarms}, [], {}, []
        for r in range(opt.rounds):
            for name, kind, service, props, args in FAULTS:
                inc, took = run_fault(name, kind, service, props, args, known)
                label = f"round {r + 1}: {name}"
                if inc is None:
                    expect(False, f"{label}: {kind} detected and blamed on the right service")
                    continue
                times.append(took)
                per_fault.setdefault(kind, []).append(round(took, 1))
                expect(True, f"{label}: {kind} detected in {took:.1f} s: {inc['summary']}")
                expect("closed_at" in inc, f"{label}: closed once the fault was gone")
                if name in REMEDIED:
                    rem = inc.get("remedy", {})
                    expect(rem.get("status") == "verified", f"{label}: fixed by runbook: {rem.get('detail')}")
                names = {e["name"] for e in inc["evidence"]}
                if name == "cpu":
                    expect("worst_victim_run_queue_p99_us" in names, f"{label}: eBPF shows who waited for a CPU")
                if name == "io":
                    expect(any(n.startswith("disk_") for n in names), f"{label}: eBPF shows disk latency")
                time.sleep(12)  # let related incidents close before the next fault
                for i in api("/v1/incidents"):
                    if i["id"] not in known and i["id"] != inc["id"]:
                        extra.append(f"{name}: {i['kind']} on {i['service']}")
                    known.add(i["id"])

        total = opt.rounds * len(FAULTS)
        results["faults"] = {
            "injected": total, "detected": len(times), "seconds": per_fault, "other_incidents": extra,
            "median_s": round(statistics.median(times), 1), "max_s": round(max(times), 1),
        }

        # A server outage must not lose what happened during it.
        server.send_signal(signal.SIGKILL)
        server.wait()
        inject("outage", ["CPUQuota=20%"], ["spin"])
        time.sleep(12)
        stop("outage")
        server = start_server()
        inc = wait_for(lambda: find("cpu_throttled", "fault-outage.service", known), 60)
        expect(inc is not None, "an incident from while the server was dead arrives after its restart")

        rec = api("/v1/recurring")
        expect(opt.rounds < 3 or len(rec) >= len(FAULTS), f"{len(rec)} recurring problems found")
        results["recurring"] = rec
        print(sh(BIN / "hostward", "recurring", env=ENV).stdout)
        print(sh(BIN / "hostward", "explain", "-id", inc["id"], env=ENV).stdout if inc else "")
        load = sh(BIN / "hostward", "loadtest", "-hosts", "5000", "-every", "5s", "-for", "30s", env=ENV, check=False)
        expect(load.returncode == 0, "load test: " + (load.stdout + load.stderr).strip())
        results["load"] = load.stdout.strip()
    finally:
        for f in FAULTS:
            stop(f[0])
        agent.terminate()
        server.terminate()
        agent.wait(20)
        server.wait(20)
        sh("umount", LOGS, check=False)
        (ROOT / "e2e-results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(results, indent=2))
        if failures:
            print((WORK / "agent.log").read_text()[-6000:])
    if failures:
        sys.exit(f"{len(failures)} expectation(s) failed:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
