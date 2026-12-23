# Hostward

[![CI](https://github.com/yasaswinivardhireddy-png/hostward/actions/workflows/ci.yml/badge.svg)](https://github.com/yasaswinivardhireddy-png/hostward/actions/workflows/ci.yml)

An SRE tool for fleets of Linux hosts, in Go with eBPF programs in C. An agent on each host finds
bottlenecks and names the service responsible, fixes the ones it has a runbook for, and checks the
host against a compliance baseline. A server ranks the problems that keep coming back across the
fleet and limits how many hosts may fix themselves at once.

## Results

CI breaks a real Linux VM in eight ways, three times each, and checks what Hostward does
([scripts/e2e.py](scripts/e2e.py)). From [this run](https://github.com/yasaswinivardhireddy-png/hostward/actions/runs/51328170691) (4 vCPUs, kernel 7.0.0-1018-aws):

| Injected fault | Incident | Detected after (median) |
|---|---|---:|
| A service with a CPU quota that is too small | `cpu_throttled` | 6.0 s |
| A service running 4 busy threads per CPU | `cpu_contention` | 6.0 s |
| A service over its soft memory limit | `memory_pressure` | 6.0 s |
| A service over its hard memory limit | `oom_kill` | 2.0 s |
| A service writing faster than its I/O limit | `io_saturation` | 6.0 s |
| Logs filling a disk | `disk_filling`, fixed by runbook | 6.0 s |
| A service leaking file descriptors | `fd_exhaustion`, fixed by runbook | 6.0 s |
| A server that stopped accepting connections | `listen_overflow` | 2.0 s |

- **24 of 24 faults detected**, each blamed on the right service, in a median of 6.0 s. The agent
  samples every 2 s and waits for three bad samples in a row, except for facts such as an OOM kill.
- **All 6 runbook fixes verified:** the incident cleared after the action.
- **No false alarms** in 60 s on the healthy host before the first fault.
- **Overhead on the idle host:** the agent used 0.32% of one core and 18.5 MB of memory; the eBPF
  programs used another 0.035% (266 ns per event).
- **Server:** 5,000 simulated hosts, 29,973 reports, 0 failed, 999 reports/s, p99 latency 11.13ms. One report in ten carried an incident. The load generator shares the machine.
- **Outage:** an incident that happened while the server was dead (SIGKILL) arrived after its restart.
- **Kubernetes:** on a kind cluster, the DaemonSet names a throttled Deployment (`busy-api`), not a pod hash.

These faults are clean and one at a time. Real incidents overlap, so expect more secondary incidents
in production than here.

## How it works

```mermaid
flowchart LR
  subgraph host [Every host: agent]
    k[eBPF: run-queue and disk latency] --> d
    p[procfs, cgroup v2, PSI, kernel log] --> d[8 detectors]
    d --> t[Incidents]
    t --> r[Runbooks]
    c[Compliance checks]
  end
  subgraph server [Server]
    s[(bbolt)] --> rec[Recurring problems]
    s --> comp[Compliance score and trend]
    l[Leases and circuit breaker]
  end
  t --> s
  c --> s
  r <--> l
  server --> m[Prometheus metrics, JSON API, CLI]
  s --> e[hostward explain: rules or LLM]
```

**Finding the bottleneck.** Utilization says a resource is busy; it does not say anyone is waiting.
Hostward uses pressure stall information (PSI), which measures the time tasks spend waiting, and
computes it from the kernel's cumulative counters because the built-in 10-second averages lag.
Then it looks for who is responsible:

- CPU quotas also raise CPU pressure. If the CPUs are not busy, the cause is a quota, not contention.
- eBPF histograms of run-queue latency per cgroup show who suffers from a noisy neighbor. They are
  aggregated in the kernel, so there is no event per context switch to copy to user space.
- A parent cgroup repeats what its child reports, so only the deepest match counts.
- OOM kills come from the kernel log. systemd removes a unit's cgroup as soon as its last process
  dies, so its `oom_kill` counter is gone before anyone can read it.
- Dropped connections are counted per host, so the agent finds the listening socket with the fullest
  accept queue in `/proc/net/tcp` and then the process that holds it.

**Fixing it.** Runbooks can delete rotated files or restart a unit, and nothing else: there is no
"run a command" action, because a config file should not be a way to get a root shell. Around them:

| Guardrail | Why |
|---|---|
| Dry run unless started with `-apply` | See what it would do before trusting it |
| Cooldown and daily maximum per host | A fix that keeps being needed is not a fix |
| Verification: the incident must clear in time, or the runbook is disabled on that host | Do not repeat what does not help |
| A lease from the server, one host at a time by default | A bad runbook must not restart the whole fleet at once |
| Two failures in a row stop the runbook everywhere until someone resets it | The runbook is wrong, not the hosts |
| No server, no fix | Without it, nobody knows how many hosts are doing the same |

**Recurring problems.** `hostward recurring` groups incidents by kind and service across hosts and
ranks them by time lost, so a long problem on one host comes before a blip on ten. It also shows how
many were fixed automatically: those are the root causes to fix for good.

**Compliance.** Checks are YAML: sysctls, file modes, config values, mount options, kernel version
and open ports. Failures lower a weighted score, `check -fix` corrects the ones marked `fix: true`
and reads them again, and waivers need a reason and an end date. The server keeps the daily score
per host and exports the fleet's mean to Prometheus.

**Explaining incidents.** `hostward explain` uses built-in rules, or any OpenAI-compatible model.
Host names, IP addresses, emails and secrets are removed before anything is sent. An answer that
cites evidence that does not exist, states a number that was not in the input or suggests a
destructive command is rejected, and the rules answer instead. It never triggers an action. This is
tested against a fake model server; I have not measured how good a particular model's answers are.

**When the server is down** agents keep detecting, and keep the latest state of each incident until
the server confirms it. Retries back off with jitter, and an overloaded server refuses reports early
instead of queueing them. Every incident has an ID and a revision, so resending is harmless.

## Run it

Needs Linux 5.17 or later with cgroup v2. Building needs Go only; the compiled eBPF object is in the
repo, and CI rebuilds it and fails if it differs from the source.

```sh
make all
export HOSTWARD_TOKEN=$(openssl rand -hex 24)
bin/hostward server &
sudo -E bin/hostward agent -config examples/agent.yaml -server http://127.0.0.1:8480   # dry run
bin/hostward incidents
bin/hostward recurring
sudo bin/hostward check -config examples/agent.yaml
```

On Kubernetes, build the image, create the secret and apply [deploy/kubernetes.yaml](deploy/kubernetes.yaml).
Without eBPF (old kernel, no privileges) the agent logs a warning and runs without latency histograms.

Tests: `make test` for unit tests with the race detector, `make e2e` for the fault injection above.
Use a throwaway VM for the latter.

## Limits

- One server on one disk. It is not in the path of detection, but fixes stop while it is down.
- Agents share one token, so a compromised host could report as another. mTLS per host is the next step.
- The server speaks plain HTTP; put it behind a TLS proxy.
- Only Linux with cgroup v2.
