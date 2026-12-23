package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
)

func TestOutboxKeepsLatestRevision(t *testing.T) {
	var o outbox
	o.put(detect.Incident{ID: "a", Rev: 1})
	o.put(detect.Incident{ID: "b", Rev: 1})
	batch, _ := o.take(10)
	o.put(detect.Incident{ID: "a", Rev: 2}) // changed while the send was failing
	o.putBack(batch, nil)
	got, _ := o.take(10)
	if len(got) != 2 || got[0].ID != "b" || got[1].Rev != 2 {
		t.Errorf("got %+v, want b and the newer a", got)
	}
}

func TestOutboxIsBounded(t *testing.T) {
	var o outbox
	for i := range maxOutbox + 10 {
		o.put(detect.Incident{ID: time.Duration(i).String()})
	}
	if len(o.order) != maxOutbox || len(o.incidents) != maxOutbox {
		t.Errorf("%d queued, %d stored", len(o.order), len(o.incidents))
	}
}

func TestIncidentsSurviveServerErrors(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	delivered := make(chan detect.Incident, 10)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n <= 2 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		var rep fleet.Report
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			t.Error(err)
		}
		for _, i := range rep.Incidents {
			delivered <- i
		}
	}))
	defer s.Close()
	a := Agent{Host: "h", Client: New(s.URL, "t", "h"), Log: slog.New(slog.DiscardHandler)}
	a.out.put(detect.Incident{ID: "a", Rev: 1})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.send(ctx, false); close(done) }()
	select {
	case i := <-delivered:
		if i.ID != "a" {
			t.Errorf("got %+v", i)
		}
	case <-time.After(20 * time.Second):
		t.Error("never delivered")
	}
	cancel()
	<-done
}
