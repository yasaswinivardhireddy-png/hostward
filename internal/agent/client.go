package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yasaswinivardhireddy-png/hostward/internal/fleet"
)

type Client struct {
	URL   string
	Token string
	Host  string
	HTTP  *http.Client
}

func New(base, token, host string) *Client {
	return &Client{URL: strings.TrimSuffix(base, "/"), Token: token, Host: host,
		HTTP: &http.Client{Timeout: 5 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &Error{resp.StatusCode, strings.TrimSpace(string(msg))}
	}
	if out == nil {
		_, err = io.Copy(io.Discard, resp.Body) // so the connection can be reused
		return err
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Error is a reply other than 2xx.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("server: %d: %s", e.Status, e.Message) }

// Permanent reports whether sending the same thing again is pointless.
func (e *Error) Permanent() bool { return e.Status == http.StatusBadRequest }

func (c *Client) Report(ctx context.Context, r fleet.Report) error {
	return c.do(ctx, http.MethodPost, "/v1/reports", r, nil)
}

func (c *Client) Get(ctx context.Context, path string, q url.Values, out any) error {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *Client) Acquire(ctx context.Context, runbook string) error {
	return c.do(ctx, http.MethodPost, "/v1/leases/acquire", fleet.LeaseRequest{Host: c.Host, Runbook: runbook}, nil)
}

func (c *Client) Release(ctx context.Context, runbook string, verified bool) error {
	return c.do(ctx, http.MethodPost, "/v1/leases/release",
		fleet.LeaseRequest{Host: c.Host, Runbook: runbook, Verified: verified}, nil)
}
