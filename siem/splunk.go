// Package siem queries a SIEM to check whether the blue team saw an offensive
// action — the automated half of the purple-team loop. Splunk first (its search
// REST API); the Querier interface leaves room for others.
package siem

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config is the SIEM connection, read from settings. Empty URL = no SIEM
// configured (checks return inconclusive).
type Config struct {
	Kind     string // "splunk" (only kind for now)
	URL      string // search API base, e.g. https://splunk.internal:8089
	Token    string // bearer token for the Splunk REST API
	Insecure bool   // skip TLS verification (self-signed lab certs)
}

// Hits is the outcome of one SIEM search.
type Hits struct {
	Count   int       // number of matching events
	First   time.Time // earliest event time, when any matched
	HasTime bool
}

// Querier runs a search over a time window and returns the hit count + earliest
// event time.
type Querier interface {
	Search(ctx context.Context, search string, earliest, latest time.Time) (Hits, error)
}

// Splunk talks to Splunk's search REST API.
type Splunk struct {
	cfg    Config
	client *http.Client
}

// NewSplunk builds a Splunk querier. A short timeout keeps a slow or unreachable
// SIEM from stalling an engagement — a failed check is inconclusive, not fatal.
func NewSplunk(cfg Config) *Splunk {
	tr := &http.Transport{}
	if cfg.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &Splunk{cfg: cfg, client: &http.Client{Timeout: 30 * time.Second, Transport: tr}}
}

// Search runs a oneshot export search and counts the results, tracking the
// earliest _time. The search string is sent as-is (the caller composes safe SPL);
// a leading "search " is added when absent, as Splunk's export endpoint requires.
func (s *Splunk) Search(ctx context.Context, search string, earliest, latest time.Time) (Hits, error) {
	spl := strings.TrimSpace(search)
	if !strings.HasPrefix(spl, "search ") && !strings.HasPrefix(spl, "|") {
		spl = "search " + spl
	}
	form := url.Values{}
	form.Set("search", spl)
	form.Set("output_mode", "json")
	form.Set("earliest_time", earliest.UTC().Format(time.RFC3339))
	form.Set("latest_time", latest.UTC().Format(time.RFC3339))
	endpoint := strings.TrimRight(s.cfg.URL, "/") + "/services/search/jobs/export"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Hits{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Hits{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return Hits{}, fmt.Errorf("splunk search returned HTTP %d", resp.StatusCode)
	}
	// The export endpoint streams one JSON object per line; a result row has a
	// "result" field (preview/metadata rows do not).
	var out Hits
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			Preview bool `json:"preview"`
			Result  *struct {
				Time string `json:"_time"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.Result == nil || row.Preview {
			continue
		}
		out.Count++
		if t, err := time.Parse(time.RFC3339, row.Result.Time); err == nil {
			if !out.HasTime || t.Before(out.First) {
				out.First, out.HasTime = t, true
			}
		}
	}
	return out, sc.Err()
}
