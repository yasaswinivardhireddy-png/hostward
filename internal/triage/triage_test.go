package triage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

var incident = detect.Incident{Host: "pay-db-7", Kind: detect.CPUThrottled, Service: "api.service",
	Summary: "api.service hit its CPU limit in 93% of scheduling periods",
	Evidence: []detect.Evidence{
		{Name: "throttled_periods", Value: "19 of 20"},
		{Name: "peer", Value: "10.1.2.3 on pay-db-7, token=abc123"},
	}}

// model answers every request with content and records what it was sent.
func model(t *testing.T, content string) (*Model, *string) {
	var sent string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = string(b)
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
	}))
	t.Cleanup(s.Close)
	return &Model{URL: s.URL, Key: "k", Name: "test-model"}, &sent
}

func TestGoodAnswerIsUsedAndNothingPrivateIsSent(t *testing.T) {
	m, sent := model(t, `{"cause": "api.service on [host] was throttled in 19 of 20 periods.", "evidence": ["throttled_periods"], "steps": ["Raise its CPU limit"]}`)
	e := Explain(context.Background(), m, incident)
	if e.Source != "test-model" || !strings.Contains(e.Cause, "pay-db-7") {
		t.Errorf("got %+v", e)
	}
	for _, private := range []string{"pay-db-7", "10.1.2.3", "abc123"} {
		if strings.Contains(*sent, private) {
			t.Errorf("sent %q to the model", private)
		}
	}
}

func TestBadAnswersFallBackToRules(t *testing.T) {
	for name, tc := range map[string]struct{ answer, why string }{
		"made-up evidence": {`{"cause": "x", "evidence": ["heap_dump"], "steps": ["y"]}`, "does not exist"},
		"made-up number":   {`{"cause": "throttled 57 times", "evidence": ["throttled_periods"], "steps": ["y"]}`, "57"},
		"destructive step": {`{"cause": "x", "evidence": ["throttled_periods"], "steps": ["run rm -rf /var"]}`, "destructive"},
		"no evidence":      {`{"cause": "x", "steps": ["y"]}`, "incomplete"},
		"prose, not JSON":  {`It is probably DNS.`, "JSON"},
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := model(t, tc.answer)
			e := Explain(context.Background(), m, incident)
			if e.Source != "rules" || !strings.Contains(e.Note, tc.why) || len(e.Steps) == 0 {
				t.Errorf("got %+v, want rules with a note about %q", e, tc.why)
			}
		})
	}
}

func TestRulesCoverEveryKind(t *testing.T) {
	for _, k := range []detect.Kind{detect.CPUContention, detect.CPUThrottled, detect.MemoryPressure, detect.OOMKill,
		detect.IOSaturation, detect.DiskFilling, detect.FDExhaustion, detect.ListenOverflow} {
		e := Explain(context.Background(), nil, detect.Incident{Kind: k, Service: "svc"})
		if len(e.Steps) == 0 || !strings.HasPrefix(e.Cause, "svc ") {
			t.Errorf("%s: %+v", k, e)
		}
	}
}

func TestRedactorKeepsUnitNames(t *testing.T) {
	r := newRedactor("")
	if got := r.clean("getty@tty1.service mailed ops@example.com"); got != "getty@tty1.service mailed [email]" {
		t.Errorf("got %q", got)
	}
}
