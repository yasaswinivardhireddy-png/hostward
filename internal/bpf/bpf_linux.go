package bpf

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/yasaswinivardhireddy-png/hostward/internal/hist"
)

// Built by `make bpf`; CI rebuilds it and fails if the committed copy differs.
//
//go:embed hostward.bpf.o
var object []byte

type Collector struct {
	coll  *ebpf.Collection
	links []link.Link
}

// Load needs CAP_BPF and CAP_PERFMON (or root) and a kernel built with BTF.
func Load() (*Collector, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise memlock limit: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("parse eBPF object: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load eBPF programs: %w", err)
	}
	c := &Collector{coll: coll}
	for name, prog := range coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		c.links = append(c.links, l)
	}
	return c, nil
}

func (c *Collector) Read() (Latencies, error) {
	l := Latencies{RunQueue: map[uint64]hist.Hist{}, Block: map[string]hist.Hist{}}
	err1 := readHists(c.coll.Maps["runq"], func(k uint64, h hist.Hist) { l.RunQueue[k] = h })
	err2 := readHists(c.coll.Maps["block"], func(k uint64, h hist.Hist) {
		l.Block[fmt.Sprintf("%d:%d", k>>32, uint32(k))] = h
	})
	return l, errors.Join(err1, err2)
}

func readHists(m *ebpf.Map, add func(uint64, hist.Hist)) error {
	var key uint64
	var perCPU []hist.Hist
	it := m.Iterate()
	for it.Next(&key, &perCPU) {
		var sum hist.Hist
		for _, h := range perCPU {
			sum.Add(h)
		}
		add(key, sum)
	}
	// An LRU map can evict entries mid-iteration; what was read is still valid.
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return err
	}
	return nil
}

func (c *Collector) Close() {
	for _, l := range c.links {
		l.Close()
	}
	c.coll.Close()
}
