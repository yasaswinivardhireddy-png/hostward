package detect

import (
	"crypto/rand"
	"sort"
	"time"
)

// Incident is a finding that lasted. It is sent to the server whole on every
// change; Rev grows with each change so that late or repeated deliveries are ignored.
type Incident struct {
	ID       string     `json:"id"`
	Rev      int        `json:"rev"`
	Host     string     `json:"host"`
	Kind     Kind       `json:"kind"`
	Target   string     `json:"target"`
	Service  string     `json:"service"`
	Summary  string     `json:"summary"`
	Peak     float64    `json:"peak"`
	Evidence []Evidence `json:"evidence"`
	OpenedAt time.Time  `json:"opened_at"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
	Remedy   *Remedy    `json:"remedy,omitempty"`
}

type Remedy struct {
	Runbook string    `json:"runbook"`
	Action  string    `json:"action"`
	Status  string    `json:"status"` // see package remedy
	Detail  string    `json:"detail,omitempty"`
	At      time.Time `json:"at"`
}

func (i *Incident) Open() bool { return i.ClosedAt == nil }

// Tracker opens an incident once a finding repeats and closes it once the
// finding stays away, so a value hovering at a threshold does not flap.
type Tracker struct {
	Host  string
	T     Thresholds
	state map[key]*entry
}

type key struct {
	kind   Kind
	target string
}

type entry struct {
	inc         *Incident // nil until open
	first       time.Time
	hits, clean int
}

// immediate findings are facts, not trends, so there is nothing to wait for: a
// killed process, or connections dropped by a server we can name. A stray drop
// that nothing accounts for has to repeat like everything else.
func (f Finding) immediate() bool {
	return f.Kind == OOMKill || f.Kind == ListenOverflow && f.Target != "host"
}

// Update applies one round of findings and returns the incidents that changed.
func (t *Tracker) Update(now time.Time, findings []Finding) []*Incident {
	if t.state == nil {
		t.state = map[key]*entry{}
	}
	var changed []*Incident
	seen := map[key]bool{}
	for _, f := range findings {
		k := key{f.Kind, f.Target}
		seen[k] = true
		e := t.state[k]
		if e == nil {
			e = &entry{first: now}
			t.state[k] = e
		}
		e.hits++
		e.clean = 0
		switch {
		case e.inc == nil && (e.hits >= t.T.OpenAfter || f.immediate()):
			e.inc = &Incident{ID: rand.Text(), Rev: 1, Host: t.Host, Kind: f.Kind, Target: f.Target,
				Service: f.Service, Summary: f.Summary, Peak: f.Value, Evidence: f.Evidence, OpenedAt: e.first}
			changed = append(changed, e.inc)
		case e.inc != nil && f.Value > e.inc.Peak*1.1:
			// Keep the evidence from the worst moment, without an update per sample.
			e.inc.Peak, e.inc.Summary, e.inc.Evidence = f.Value, f.Summary, f.Evidence
			e.inc.Rev++
			changed = append(changed, e.inc)
		}
	}
	for k, e := range t.state {
		if seen[k] {
			continue
		}
		if e.inc == nil {
			delete(t.state, k)
			continue
		}
		e.clean++
		if e.clean >= t.T.CloseAfter {
			at := now
			e.inc.ClosedAt = &at
			e.inc.Rev++
			changed = append(changed, e.inc)
			delete(t.state, k)
		}
	}
	return changed
}

// OpenIncidents returns the open incidents, oldest first.
func (t *Tracker) OpenIncidents() []*Incident {
	var out []*Incident
	for _, e := range t.state {
		if e.inc != nil {
			out = append(out, e.inc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedAt.Before(out[j].OpenedAt) })
	return out
}
