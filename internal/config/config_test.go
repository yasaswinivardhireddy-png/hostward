package config

import (
	"strings"
	"testing"
)

func TestExampleConfigIsValid(t *testing.T) {
	c, err := Load("../../examples/agent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Runbooks) != 2 || len(c.Compliance.Checks) != 10 {
		t.Errorf("got %d runbooks and %d checks", len(c.Runbooks), len(c.Compliance.Checks))
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	runbook := func(action string) string {
		return "runbooks: [{name: r, kind: disk_filling, service: x, action: " + action + "}]"
	}
	for name, tc := range map[string]struct{ yaml, want string }{
		"misspelled guardrail": {"runbooks: [{name: r, kind: k, service: s, cooldwn: 1h}]", "cooldwn"},
		"shell command":        {runbook("{type: exec}"), "unknown action"},
		"delete everything":    {runbook(`{type: delete_files, dir: /var/log, match: "*"}`), "narrower"},
		"delete in root":       {runbook(`{type: delete_files, dir: "/tmp/..", match: "*.log"}`), "other than /"},
		"unit as an option":    {runbook(`{type: restart_unit, unit: "--force.service"}`), "bad unit name"},
		"fix a config file":    {"compliance: {checks: [{id: a, type: config_value, path: /a, key: b, equals: c, fix: true}]}", "fix is only"},
		"sysctl path escape":   {`compliance: {checks: [{id: a, type: sysctl, key: "../../etc/x", equals: "1"}]}`, "bad sysctl key"},
		"waiver, no reason":    {`compliance: {checks: [{id: a, type: listen_ports}], waivers: [{check: a, until: "2030-01-01"}]}`, "reason"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}
