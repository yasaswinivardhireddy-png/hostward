package agent

import (
	"sync"

	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

// outbox holds what the server has not acknowledged. An incident is always sent
// whole, so only its latest revision is kept, which bounds the outbox by the
// number of incidents and not by how long the server was away.
type outbox struct {
	mu         sync.Mutex
	order      []string
	incidents  map[string]detect.Incident
	compliance *comply.Report
	signal     chan struct{}
}

const maxOutbox = 5000

func (o *outbox) init() {
	if o.incidents == nil {
		o.incidents = map[string]detect.Incident{}
		o.signal = make(chan struct{}, 1)
	}
}

func (o *outbox) notify() {
	select {
	case o.signal <- struct{}{}:
	default:
	}
}

func (o *outbox) put(i detect.Incident) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	if i.Remedy != nil {
		r := *i.Remedy // the engine keeps changing its copy
		i.Remedy = &r
	}
	if _, ok := o.incidents[i.ID]; !ok {
		if len(o.order) == maxOutbox {
			delete(o.incidents, o.order[0])
			o.order = o.order[1:]
		}
		o.order = append(o.order, i.ID)
	}
	o.incidents[i.ID] = i
	o.notify()
}

func (o *outbox) setCompliance(r *comply.Report) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	o.compliance = r
	o.notify()
}

func (o *outbox) take(n int) ([]detect.Incident, *comply.Report) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	n = min(n, len(o.order))
	out := make([]detect.Incident, 0, n)
	for _, id := range o.order[:n] {
		out = append(out, o.incidents[id])
		delete(o.incidents, id)
	}
	o.order = append([]string(nil), o.order[n:]...)
	if len(o.order) > 0 {
		o.notify()
	}
	c := o.compliance
	o.compliance = nil
	return out, c
}

// putBack returns an unsent batch to the front, unless something newer about
// the same incident arrived meanwhile.
func (o *outbox) putBack(batch []detect.Incident, c *comply.Report) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var ids []string
	for _, i := range batch {
		if _, newer := o.incidents[i.ID]; !newer {
			o.incidents[i.ID] = i
			ids = append(ids, i.ID)
		}
	}
	o.order = append(ids, o.order...)
	if o.compliance == nil {
		o.compliance = c
	}
}

// wake fires when there is something to send. While the server is failing it
// never fires, so new incidents cannot cut the backoff short.
func (o *outbox) wake(healthy bool) <-chan struct{} {
	if !healthy {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.init()
	return o.signal
}
