// Package hist holds the log2 latency histograms that the eBPF programs fill.
package hist

// Slots must match HIST_SLOTS in bpf/hostward.bpf.c. Slot i counts latencies in
// [2^i, 2^(i+1)) microseconds; slot 0 also holds everything below 2 µs.
const Slots = 27

type Hist [Slots]uint64

func (h Hist) Count() uint64 {
	var n uint64
	for _, c := range h {
		n += c
	}
	return n
}

func (h *Hist) Add(o Hist) {
	for i, c := range o {
		h[i] += c
	}
}

// Sub returns h - prev. Counters that went backwards (the kernel evicted and
// recreated the map entry) are treated as starting from zero.
func (h Hist) Sub(prev Hist) Hist {
	var d Hist
	for i := range h {
		if h[i] >= prev[i] {
			d[i] = h[i] - prev[i]
		} else {
			d[i] = h[i]
		}
	}
	return d
}

// QuantileMicros returns the upper bound of the slot holding quantile q, so the
// result never understates a latency but can overstate it by up to 2x.
func (h Hist) QuantileMicros(q float64) uint64 {
	total := h.Count()
	if total == 0 {
		return 0
	}
	rank := uint64(q * float64(total))
	if rank >= total {
		rank = total - 1
	}
	var seen uint64
	for i, c := range h {
		seen += c
		if seen > rank {
			return 1 << (i + 1)
		}
	}
	return 1 << Slots
}
