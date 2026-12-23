package fleet

import (
	"sort"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
)

// Recurring is one problem seen again and again: the same kind of incident on
// the same service, on any host.
type Recurring struct {
	Kind        detect.Kind `json:"kind"`
	Service     string      `json:"service"`
	Occurrences int         `json:"occurrences"`
	Hosts       int         `json:"hosts"`
	Minutes     float64     `json:"minutes"`    // total time spent in this state
	AutoFixed   int         `json:"auto_fixed"` // cleared by a runbook
	LastSeen    time.Time   `json:"last_seen"`
	Example     string      `json:"example"` // the latest summary
}

const minOccurrences = 3

// FindRecurring groups incidents and ranks the groups by time lost, which puts a
// long problem on few hosts above a blip on many. A problem counts as recurring
// after three occurrences or on two hosts.
func FindRecurring(incidents []detect.Incident, now time.Time) []Recurring {
	type key struct {
		kind    detect.Kind
		service string
	}
	groups := map[key]*Recurring{}
	hosts := map[key]map[string]bool{}
	for _, in := range incidents {
		k := key{in.Kind, in.Service}
		g := groups[k]
		if g == nil {
			g = &Recurring{Kind: in.Kind, Service: in.Service}
			groups[k], hosts[k] = g, map[string]bool{}
		}
		end := now
		if in.ClosedAt != nil {
			end = *in.ClosedAt
		}
		g.Occurrences++
		g.Minutes += end.Sub(in.OpenedAt).Minutes()
		hosts[k][in.Host] = true
		if in.Remedy != nil && in.Remedy.Status == "verified" {
			g.AutoFixed++
		}
		if in.OpenedAt.After(g.LastSeen) {
			g.LastSeen, g.Example = in.OpenedAt, in.Summary
		}
	}
	out := []Recurring{}
	for k, g := range groups {
		g.Hosts = len(hosts[k])
		if g.Occurrences >= minOccurrences || g.Hosts >= 2 {
			out = append(out, *g)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Minutes != b.Minutes {
			return a.Minutes > b.Minutes
		}
		return string(a.Kind)+a.Service < string(b.Kind)+b.Service
	})
	return out
}

type ComplianceSummary struct {
	Hosts     int          `json:"hosts"`
	Score     float64      `json:"score"` // mean over hosts
	Compliant int          `json:"compliant"`
	Failing   []CheckCount `json:"failing"` // most hosts first
	Trend     []DayScore   `json:"trend"`
}

type CheckCount struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Hosts []string `json:"hosts"`
}

type DayScore struct {
	Day   string  `json:"day"`
	Score float64 `json:"score"`
	Hosts int     `json:"hosts"`
}

func Summarize(hosts []HostCompliance, days map[string][]float64) ComplianceSummary {
	s := ComplianceSummary{Hosts: len(hosts), Failing: []CheckCount{}, Trend: []DayScore{}}
	failing := map[string]*CheckCount{}
	for _, h := range hosts {
		s.Score += h.Report.Score / float64(len(hosts))
		ok := true
		for _, r := range h.Report.Results {
			if r.Status == comply.Pass || r.Status == comply.Waived {
				continue
			}
			ok = false
			if failing[r.ID] == nil {
				failing[r.ID] = &CheckCount{ID: r.ID, Title: r.Title}
			}
			failing[r.ID].Hosts = append(failing[r.ID].Hosts, h.Host)
		}
		if ok {
			s.Compliant++
		}
	}
	for _, c := range failing {
		s.Failing = append(s.Failing, *c)
	}
	sort.Slice(s.Failing, func(i, j int) bool {
		a, b := s.Failing[i], s.Failing[j]
		if len(a.Hosts) != len(b.Hosts) {
			return len(a.Hosts) > len(b.Hosts)
		}
		return a.ID < b.ID
	})
	for day, scores := range days {
		d := DayScore{Day: day, Hosts: len(scores)}
		for _, v := range scores {
			d.Score += v / float64(len(scores))
		}
		s.Trend = append(s.Trend, d)
	}
	sort.Slice(s.Trend, func(i, j int) bool { return s.Trend[i].Day < s.Trend[j].Day })
	return s
}
