// Package fleet is the server: it collects incidents and compliance reports from
// every host, finds problems that keep coming back, and hands out the leases
// that limit how many hosts remediate at once.
package fleet

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"go.etcd.io/bbolt"

	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

var (
	bucketIncidents  = []byte("incidents")
	bucketCompliance = []byte("compliance") // latest report by host
	bucketScores     = []byte("scores")     // host/day -> last score of that day
	bucketRunbooks   = []byte("runbooks")
)

type Store struct{ db *bbolt.DB }

func OpenStore(path string) (*Store, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{bucketIncidents, bucketCompliance, bucketScores, bucketRunbooks} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SaveReport stores incidents and compliance in one transaction. Batch lets
// concurrent requests share an fsync. An incident revision that is not newer than
// the stored one is ignored, so agents can safely resend.
func (s *Store) SaveReport(host string, incidents []detect.Incident, rep *comply.Report) error {
	if len(incidents) == 0 && rep == nil {
		return nil
	}
	return s.db.Batch(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketIncidents)
		for _, in := range incidents {
			k := []byte(in.ID)
			if old := b.Get(k); old != nil {
				var prev detect.Incident
				if err := json.Unmarshal(old, &prev); err != nil {
					return err
				}
				if prev.Rev >= in.Rev || prev.Host != in.Host {
					continue
				}
			}
			if err := put(b, k, in); err != nil {
				return err
			}
		}
		if rep != nil {
			if err := put(tx.Bucket(bucketCompliance), []byte(host), rep); err != nil {
				return err
			}
			day := host + "/" + rep.At.UTC().Format(time.DateOnly)
			return put(tx.Bucket(bucketScores), []byte(day), rep.Score)
		}
		return nil
	})
}

func put(b *bbolt.Bucket, k []byte, v any) error {
	j, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(k, j)
}

// Incidents returns those that match, newest first.
func (s *Store) Incidents(match func(*detect.Incident) bool) ([]detect.Incident, error) {
	out := []detect.Incident{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketIncidents).ForEach(func(_, v []byte) error {
			var in detect.Incident
			if err := json.Unmarshal(v, &in); err != nil {
				return err
			}
			if match(&in) {
				out = append(out, in)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedAt.After(out[j].OpenedAt) })
	return out, err
}

// Prune deletes incidents that closed before the cutoff.
func (s *Store) Prune(cutoff time.Time) (n int, err error) {
	old, err := s.Incidents(func(i *detect.Incident) bool { return i.ClosedAt != nil && i.ClosedAt.Before(cutoff) })
	if err != nil || len(old) == 0 {
		return 0, err
	}
	err = s.db.Update(func(tx *bbolt.Tx) error {
		for _, i := range old {
			if err := tx.Bucket(bucketIncidents).Delete([]byte(i.ID)); err != nil {
				return err
			}
		}
		return nil
	})
	return len(old), err
}

type HostCompliance struct {
	Host   string        `json:"host"`
	Report comply.Report `json:"report"`
}

func (s *Store) Compliance() ([]HostCompliance, map[string][]float64, error) {
	var hosts []HostCompliance
	days := map[string][]float64{} // day -> scores
	err := s.db.View(func(tx *bbolt.Tx) error {
		err := tx.Bucket(bucketCompliance).ForEach(func(k, v []byte) error {
			h := HostCompliance{Host: string(k)}
			hosts = append(hosts, h)
			return json.Unmarshal(v, &hosts[len(hosts)-1].Report)
		})
		if err != nil {
			return err
		}
		return tx.Bucket(bucketScores).ForEach(func(k, v []byte) error {
			var score float64
			if err := json.Unmarshal(v, &score); err != nil {
				return err
			}
			day := string(k[len(k)-len(time.DateOnly):])
			days[day] = append(days[day], score)
			return nil
		})
	})
	return hosts, days, err
}

// runbookState is what the server knows about a runbook across the fleet.
type runbookState struct {
	Leases   map[string]time.Time `json:"leases"` // host -> expiry
	Failures int                  `json:"failures"`
}

const (
	leaseTTL = 10 * time.Minute
	// After this many failures in a row the runbook is stopped everywhere: it is
	// the runbook that is wrong, not the hosts.
	maxFailures = 2
)

// Lease state is stored, not just held in memory, so a server restart cannot
// let a second group of hosts start while the first is still going.
func (s *Store) Acquire(runbook, host string, limit int, now time.Time) error {
	return s.updateRunbook(runbook, func(r *runbookState) error {
		if r.Failures >= maxFailures {
			return fmt.Errorf("stopped fleet-wide after %d failures in a row", r.Failures)
		}
		for h, exp := range r.Leases {
			if now.After(exp) {
				delete(r.Leases, h)
			}
		}
		if _, mine := r.Leases[host]; !mine && len(r.Leases) >= limit {
			return fmt.Errorf("%d other host(s) running it already", len(r.Leases))
		}
		r.Leases[host] = now.Add(leaseTTL)
		return nil
	})
}

func (s *Store) Release(runbook, host string, verified bool) error {
	return s.updateRunbook(runbook, func(r *runbookState) error {
		if _, ok := r.Leases[host]; !ok {
			return nil // a repeated release must not count twice
		}
		delete(r.Leases, host)
		if verified {
			r.Failures = 0
		} else {
			r.Failures++
		}
		return nil
	})
}

func (s *Store) ResetRunbook(runbook string) error {
	return s.updateRunbook(runbook, func(r *runbookState) error { r.Failures = 0; return nil })
}

func (s *Store) updateRunbook(name string, f func(*runbookState) error) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketRunbooks)
		var r runbookState
		if v := b.Get([]byte(name)); v != nil {
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
		}
		if r.Leases == nil {
			r.Leases = map[string]time.Time{}
		}
		if err := f(&r); err != nil {
			return err
		}
		return put(b, []byte(name), r)
	})
}
