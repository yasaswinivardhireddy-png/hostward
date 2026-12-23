//go:build !linux

package bpf

import "errors"

type Collector struct{}

func Load() (*Collector, error)             { return nil, errors.New("eBPF needs Linux") }
func (*Collector) Read() (Latencies, error) { return Latencies{}, nil }
func (*Collector) Close()                   {}
