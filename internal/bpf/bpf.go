// Package bpf loads the eBPF programs in bpf/hostward.bpf.c and reads their histograms.
package bpf

import "github.com/yasaswinivardhireddy-png/hostward/internal/hist"

// Latencies are histograms accumulated since the programs were attached.
type Latencies struct {
	RunQueue map[uint64]hist.Hist // by cgroup id
	Block    map[string]hist.Hist // by disk, as "major:minor"
}

// Since returns the latencies recorded after prev was read.
func (l Latencies) Since(prev Latencies) Latencies {
	d := Latencies{RunQueue: map[uint64]hist.Hist{}, Block: map[string]hist.Hist{}}
	for k, h := range l.RunQueue {
		if s := h.Sub(prev.RunQueue[k]); s.Count() > 0 {
			d.RunQueue[k] = s
		}
	}
	for k, h := range l.Block {
		if s := h.Sub(prev.Block[k]); s.Count() > 0 {
			d.Block[k] = s
		}
	}
	return d
}
