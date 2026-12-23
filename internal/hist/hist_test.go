package hist

import "testing"

func TestQuantileIsUpperBoundOfSlot(t *testing.T) {
	var h Hist
	h[3] = 98 // 8-16 µs
	h[12] = 2 // 4-8 ms
	if got := h.QuantileMicros(0.5); got != 16 {
		t.Errorf("p50 = %d, want 16", got)
	}
	if got := h.QuantileMicros(0.99); got != 8192 {
		t.Errorf("p99 = %d, want 8192", got)
	}
	if got := (Hist{}).QuantileMicros(0.99); got != 0 {
		t.Errorf("empty p99 = %d, want 0", got)
	}
}

func TestSubHandlesRecreatedEntry(t *testing.T) {
	prev, cur := Hist{10, 5}, Hist{12, 1}
	if d := cur.Sub(prev); d[0] != 2 || d[1] != 1 {
		t.Errorf("got %v", d)
	}
}
