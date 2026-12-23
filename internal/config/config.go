// Package config reads the agent's YAML file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yasaswinivardhireddy-png/hostward/internal/comply"
	"github.com/yasaswinivardhireddy-png/hostward/internal/detect"
	"github.com/yasaswinivardhireddy-png/hostward/internal/remedy"
)

type Config struct {
	Interval   time.Duration     `yaml:"interval"`
	CheckEvery time.Duration     `yaml:"check_every"`
	Thresholds detect.Thresholds `yaml:"thresholds"`
	Runbooks   []remedy.Runbook  `yaml:"runbooks"`
	Compliance comply.Policy     `yaml:"compliance"`
}

func Default() Config {
	return Config{Interval: 2 * time.Second, CheckEvery: 15 * time.Minute, Thresholds: detect.DefaultThresholds()}
}

func Load(path string) (Config, error) {
	if path == "" {
		return Default(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c, err := Parse(b)
	if err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse rejects unknown fields: a misspelled guardrail must not be ignored.
func Parse(b []byte) (Config, error) {
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return c, err
	}
	if c.Interval < 500*time.Millisecond {
		return c, errors.New("interval must be at least 500ms")
	}
	if c.CheckEvery < time.Second {
		return c, errors.New("check_every must be at least 1s")
	}
	if c.Thresholds.OpenAfter < 1 || c.Thresholds.CloseAfter < 1 {
		return c, errors.New("open_after and close_after must be at least 1")
	}
	names := map[string]bool{}
	for i := range c.Runbooks {
		r := &c.Runbooks[i]
		if err := r.Validate(); err != nil {
			return c, err
		}
		if names[r.Name] {
			return c, fmt.Errorf("two runbooks named %q", r.Name)
		}
		names[r.Name] = true
	}
	return c, c.Compliance.Validate()
}
