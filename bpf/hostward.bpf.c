// SPDX-License-Identifier: GPL-2.0
//
// Two latency sources that /proc cannot give:
//   - run-queue latency per cgroup: how long a runnable task waited for a CPU
//   - block I/O latency per disk: from issue to completion
//
// Both are aggregated in the kernel into log2 histograms, so user space reads a
// few maps every interval instead of receiving an event per context switch.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define HIST_SLOTS 27
#define TASK_RUNNING 0

// Only the fields used here. CO-RE relocates them against the running kernel's
// BTF, so no vmlinux.h is needed and one object works across kernel versions.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct kernfs_node {
	__u64 id;
};
struct cgroup {
	struct kernfs_node *kn;
};
struct css_set {
	struct cgroup *dfl_cgrp;
};
struct task_struct {
	unsigned int __state;
	int pid;
	struct css_set *cgroups;
};
struct gendisk {
	int major;
	int first_minor;
};
struct request_queue {
	struct gendisk *disk;
};
struct request {
	struct request_queue *q;
};
#pragma clang attribute pop

struct hist {
	__u64 slots[HIST_SLOTS];
};

static const struct hist zero_hist;

// Task storage is freed with the task, so exits need no cleanup.
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} enqueued SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64); // cgroup id, which is the inode of its cgroupfs directory
	__type(value, struct hist);
} runq SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); // struct request *
	__type(value, __u64);
} issued SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, __u64); // major << 32 | first_minor
	__type(value, struct hist);
} block SEC(".maps");

static __always_inline __u32 slot_of(__u64 ns)
{
	__u64 us = ns / 1000;
	__u32 slot = 0;

	// Bounded binary search for floor(log2(us)); the verifier needs no loop.
	if (us >> 32) { us >>= 32; slot += 32; }
	if (us >> 16) { us >>= 16; slot += 16; }
	if (us >> 8)  { us >>= 8;  slot += 8; }
	if (us >> 4)  { us >>= 4;  slot += 4; }
	if (us >> 2)  { us >>= 2;  slot += 2; }
	if (us >> 1)  { slot += 1; }
	return slot < HIST_SLOTS ? slot : HIST_SLOTS - 1;
}

static __always_inline void record(void *map, __u64 key, __u64 ns)
{
	struct hist *h = bpf_map_lookup_elem(map, &key);

	if (!h) {
		bpf_map_update_elem(map, &key, &zero_hist, BPF_NOEXIST);
		h = bpf_map_lookup_elem(map, &key);
		if (!h)
			return;
	}
	__u32 slot = slot_of(ns);

	if (slot < HIST_SLOTS)
		h->slots[slot]++; // per-CPU map: no atomics needed
}

static __always_inline void mark_enqueued(struct task_struct *p)
{
	__u64 *ts;

	if (!p->pid) // the idle task is always runnable
		return;
	ts = bpf_task_storage_get(&enqueued, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (ts)
		*ts = bpf_ktime_get_ns();
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_wakeup, struct task_struct *p)
{
	mark_enqueued(p);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_wakeup_new, struct task_struct *p)
{
	mark_enqueued(p);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, _Bool preempt, struct task_struct *prev, struct task_struct *next)
{
	__u64 *ts, start;

	// A task switched out while still runnable goes straight back in the queue.
	if (prev->__state == TASK_RUNNING)
		mark_enqueued(prev);

	if (!next->pid)
		return 0;
	ts = bpf_task_storage_get(&enqueued, next, 0, 0);
	if (!ts || !*ts)
		return 0;
	start = *ts;
	*ts = 0;
	record(&runq, next->cgroups->dfl_cgrp->kn->id, bpf_ktime_get_ns() - start);
	return 0;
}

SEC("tp_btf/block_rq_issue")
int BPF_PROG(on_issue, struct request *rq)
{
	__u64 key = (__u64)rq, now = bpf_ktime_get_ns();

	bpf_map_update_elem(&issued, &key, &now, BPF_ANY);
	return 0;
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(on_complete, struct request *rq)
{
	__u64 key = (__u64)rq, *start;
	struct gendisk *disk;

	start = bpf_map_lookup_elem(&issued, &key);
	if (!start)
		return 0;
	disk = rq->q->disk;
	if (disk)
		record(&block, (__u64)disk->major << 32 | (__u32)disk->first_minor,
		       bpf_ktime_get_ns() - *start);
	bpf_map_delete_elem(&issued, &key);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
