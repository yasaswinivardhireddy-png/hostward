// Package comply checks a host against a baseline written as policy in YAML.
package comply

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/host"
)

// Check is one rule. Which fields apply depends on Type:
//
//	sysctl        key, and equals, min or max
//	file_mode     path, max_mode
//	config_value  path, key, equals (first match wins, as in sshd_config)
//	mount_option  path, options
//	kernel_min    equals
//	listen_ports  ports: the only ones that may listen on all addresses
type Check struct {
	ID      string   `yaml:"id"`
	Title   string   `yaml:"title"`
	Type    string   `yaml:"type"`
	Weight  int      `yaml:"weight"`
	Key     string   `yaml:"key"`
	Path    string   `yaml:"path"`
	Equals  string   `yaml:"equals"`
	Min     *int64   `yaml:"min"`
	Max     *int64   `yaml:"max"`
	MaxMode string   `yaml:"max_mode"`
	Options []string `yaml:"options"`
	Ports   []int    `yaml:"ports"`
	Fix     bool     `yaml:"fix"` // allow `check --fix` to correct it
}

// Waiver excuses a check until a date. After that it fails again, so exceptions
// cannot be forgotten.
type Waiver struct {
	Check  string `yaml:"check"`
	Host   string `yaml:"host"` // glob
	Until  string `yaml:"until"`
	Reason string `yaml:"reason"`
}

type Policy struct {
	Checks  []Check  `yaml:"checks"`
	Waivers []Waiver `yaml:"waivers"`
}

type Status string

const (
	Pass   Status = "pass"
	Fail   Status = "fail"
	Waived Status = "waived"
	Error  Status = "error" // could not be evaluated; counts as not compliant
)

type Result struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Weight int    `json:"weight"`
	Status Status `json:"status"`
	Got    string `json:"got"`
	Want   string `json:"want"`
	Fixed  bool   `json:"fixed,omitempty"`
}

type Report struct {
	At      time.Time `json:"at"`
	Score   float64   `json:"score"`
	Results []Result  `json:"results"`
}

var sysctlKey = regexp.MustCompile(`^[a-z0-9_]+(\.[a-zA-Z0-9_-]+)+$`)

func (p *Policy) Validate() error {
	ids := map[string]bool{}
	for i := range p.Checks {
		c := &p.Checks[i]
		if c.ID == "" || ids[c.ID] {
			return fmt.Errorf("check %d: missing or duplicate id %q", i+1, c.ID)
		}
		ids[c.ID] = true
		if c.Weight <= 0 {
			c.Weight = 1
		}
		if err := c.validate(); err != nil {
			return fmt.Errorf("check %s: %w", c.ID, err)
		}
	}
	for _, w := range p.Waivers {
		if !ids[w.Check] {
			return fmt.Errorf("waiver for unknown check %q", w.Check)
		}
		if _, err := time.Parse(time.DateOnly, w.Until); err != nil {
			return fmt.Errorf("waiver for %s: until must be YYYY-MM-DD", w.Check)
		}
		if w.Reason == "" {
			return fmt.Errorf("waiver for %s: needs a reason", w.Check)
		}
	}
	return nil
}

func (c Check) validate() error {
	if c.Fix && c.Type != "sysctl" && c.Type != "file_mode" {
		return errors.New("fix is only supported for sysctl and file_mode")
	}
	switch c.Type {
	case "sysctl":
		if !sysctlKey.MatchString(c.Key) {
			return fmt.Errorf("bad sysctl key %q", c.Key)
		}
		if c.Equals == "" && c.Min == nil && c.Max == nil {
			return errors.New("needs equals, min or max")
		}
	case "file_mode":
		if _, err := strconv.ParseUint(c.MaxMode, 8, 32); err != nil || c.Path == "" {
			return errors.New("needs a path and an octal max_mode")
		}
	case "config_value":
		if c.Path == "" || c.Key == "" || c.Equals == "" {
			return errors.New("needs path, key and equals")
		}
	case "mount_option":
		if c.Path == "" || len(c.Options) == 0 {
			return errors.New("needs path and options")
		}
	case "kernel_min":
		if len(numbers(c.Equals)) == 0 {
			return errors.New("needs a version in equals")
		}
	case "listen_ports":
	default:
		return fmt.Errorf("unknown type %q", c.Type)
	}
	return nil
}

// Run evaluates every check, first correcting the fixable ones if fix is set.
func (p *Policy) Run(f host.FS, hostname string, now time.Time, fix bool) Report {
	r := Report{At: now, Score: 100}
	var passed, total int
	for _, c := range p.Checks {
		res := c.eval(f)
		waived := p.waived(c.ID, hostname, now)
		if fix && c.Fix && res.Status == Fail && !waived {
			if err := c.fix(f); err != nil {
				res.Got += " (fix failed: " + err.Error() + ")"
			} else {
				res = c.eval(f) // trust a second reading, not the write
				res.Fixed = res.Status == Pass
			}
		}
		if res.Status != Pass && waived {
			res.Status = Waived
		} else {
			total += c.Weight
			if res.Status == Pass {
				passed += c.Weight
			}
		}
		r.Results = append(r.Results, res)
	}
	if total > 0 {
		r.Score = 100 * float64(passed) / float64(total)
	}
	return r
}

func (p *Policy) waived(id, hostname string, now time.Time) bool {
	for _, w := range p.Waivers {
		if ok, _ := path.Match(w.Host, hostname); !ok || w.Check != id {
			continue
		}
		until, err := time.Parse(time.DateOnly, w.Until)
		if err == nil && now.Before(until.AddDate(0, 0, 1)) {
			return true
		}
	}
	return false
}

func (c Check) eval(f host.FS) Result {
	got, want, ok, err := c.measure(f)
	r := Result{ID: c.ID, Title: c.Title, Weight: c.Weight, Got: got, Want: want, Status: Fail}
	if ok {
		r.Status = Pass
	}
	if err != nil {
		r.Status, r.Got = Error, err.Error()
	}
	return r
}

func (c Check) measure(f host.FS) (got, want string, ok bool, err error) {
	switch c.Type {
	case "sysctl":
		b, err := os.ReadFile(c.sysctlPath(f))
		if err != nil {
			return "", "", false, err
		}
		got = strings.Join(strings.Fields(string(b)), " ")
		if c.Equals != "" {
			return got, c.Equals, got == c.Equals, nil
		}
		n, err := strconv.ParseInt(got, 10, 64)
		if err != nil {
			return "", "", false, err
		}
		ok = (c.Min == nil || n >= *c.Min) && (c.Max == nil || n <= *c.Max)
		return got, c.bounds(), ok, nil

	case "file_mode":
		fi, err := os.Stat(filepath.Join(f.Root, c.Path))
		if err != nil {
			return "", "", false, err
		}
		limit, _ := strconv.ParseUint(c.MaxMode, 8, 32)
		mode := fi.Mode().Perm()
		return fmt.Sprintf("%04o", mode), "at most " + c.MaxMode, mode&^fs.FileMode(limit) == 0, nil

	case "config_value":
		b, err := os.ReadFile(filepath.Join(f.Root, c.Path))
		if err != nil {
			return "", "", false, err
		}
		got = configValue(string(b), c.Key)
		if got == "" {
			return "not set", c.Equals, false, nil
		}
		return got, c.Equals, strings.EqualFold(got, c.Equals), nil

	case "mount_option":
		want = strings.Join(c.Options, ",")
		opts, found := f.MountOptions(c.Path)
		if !found {
			return "not a separate mount", want, false, nil
		}
		for _, o := range c.Options {
			if !slices.Contains(opts, o) {
				return strings.Join(opts, ","), want, false, nil
			}
		}
		return want, want, true, nil

	case "kernel_min":
		b, err := os.ReadFile(filepath.Join(f.Proc, "sys", "kernel", "osrelease"))
		if err != nil {
			return "", "", false, err
		}
		got = strings.TrimSpace(string(b))
		return got, "at least " + c.Equals, versionAtLeast(got, c.Equals), nil

	case "listen_ports":
		want = fmt.Sprint("only ", c.Ports)
		var extra []int
		for _, l := range f.Listeners() {
			if l.Any && !slices.Contains(c.Ports, l.Port) && !slices.Contains(extra, l.Port) {
				extra = append(extra, l.Port)
			}
		}
		if len(extra) > 0 {
			slices.Sort(extra)
			return fmt.Sprint("also open: ", extra), want, false, nil
		}
		return "no others", want, true, nil
	}
	return "", "", false, fmt.Errorf("unknown type %q", c.Type)
}

func (c Check) sysctlPath(f host.FS) string {
	return filepath.Join(f.Proc, "sys", filepath.FromSlash(strings.ReplaceAll(c.Key, ".", "/")))
}

func (c Check) bounds() string {
	var s []string
	if c.Min != nil {
		s = append(s, fmt.Sprintf(">= %d", *c.Min))
	}
	if c.Max != nil {
		s = append(s, fmt.Sprintf("<= %d", *c.Max))
	}
	return strings.Join(s, " and ")
}

func (c Check) fix(f host.FS) error {
	switch c.Type {
	case "sysctl":
		v := c.Equals
		if v == "" && c.Min != nil {
			v = strconv.FormatInt(*c.Min, 10)
		}
		if v == "" {
			v = strconv.FormatInt(*c.Max, 10)
		}
		return os.WriteFile(c.sysctlPath(f), []byte(v), 0o644)
	case "file_mode":
		p := filepath.Join(f.Root, c.Path)
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		limit, _ := strconv.ParseUint(c.MaxMode, 8, 32)
		return os.Chmod(p, fi.Mode().Perm()&fs.FileMode(limit))
	}
	return errors.New("not fixable")
}

// configValue reads "Key value" and "key = value" files. Like sshd, the first
// uncommented occurrence wins and keys are case-insensitive. Match blocks only
// apply to some connections, so reading stops there.
func configValue(text, key string) string {
	for line := range strings.Lines(text) {
		f := strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t=\r\n", r) })
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if strings.EqualFold(f[0], "Match") {
			break
		}
		if strings.EqualFold(f[0], key) && len(f) > 1 {
			return f[1]
		}
	}
	return ""
}

func versionAtLeast(got, want string) bool {
	g, w := numbers(got), numbers(want)
	for i := range w {
		if i >= len(g) || g[i] < w[i] {
			return false
		}
		if g[i] > w[i] {
			return true
		}
	}
	return true
}

// numbers reads the leading dotted number of a version: "6.8.0-45-generic" is 6, 8, 0.
func numbers(v string) []int {
	var out []int
	v, _, _ = strings.Cut(v, "-")
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}
