// Package purple holds the purple-team logic shared by the HTTP API and the MCP
// server: the SIEM connection config, resolving a finding's target host, running
// the SIEM detection check, and recording the verdict. Keeping it here (rather
// than in server) lets the autonomous MCP tools reach the same behavior without
// importing the HTTP layer.
package purple

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secret"
	"github.com/Autumn-27/artex/siem"
	"github.com/Autumn-27/artex/sigma"
)

// SettingSIEMConfig is the settings key the SIEM config JSON is stored under.
const SettingSIEMConfig = "siem_config"

// SIEMConfig is the stored SIEM connection plus the SPL templates used to check a
// finding. {host} in a template is replaced with the finding's target host. The
// token is encrypted at rest and never returned to the UI.
type SIEMConfig struct {
	Kind        string `json:"kind"`
	URL         string `json:"url"`
	Token       string `json:"token,omitempty"`
	Insecure    bool   `json:"insecure"`
	AlertSearch string `json:"alert_search"` // optional; hits here => detected
	EventSearch string `json:"event_search"` // optional; hits here => logged (default index=* {host})
	LookbackMin int    `json:"lookback_min"`
	WindowMin   int    `json:"window_min"`
}

// LoadSIEMConfig reads and decrypts the stored SIEM config, applying defaults.
func LoadSIEMConfig(pg *db.DB) SIEMConfig {
	var c SIEMConfig
	if v, ok, _ := pg.GetSetting(SettingSIEMConfig); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &c)
		c.Token = secret.Dec(c.Token)
	}
	if c.LookbackMin == 0 {
		c.LookbackMin = 5
	}
	if c.WindowMin == 0 {
		c.WindowMin = 60
	}
	if c.EventSearch == "" {
		c.EventSearch = "index=* {host}"
	}
	return c
}

// SaveSIEMConfig stores the config. A blank in.Token keeps the stored one (the UI
// never sees it); a new token is encrypted at rest.
func SaveSIEMConfig(pg *db.DB, in SIEMConfig) error {
	if strings.TrimSpace(in.Token) == "" {
		in.Token = LoadSIEMConfig(pg).Token
	}
	in.Token = secret.Enc(in.Token)
	raw, _ := json.Marshal(in)
	return pg.SetSetting(SettingSIEMConfig, string(raw))
}

// Masked returns the config for display: every field except the token, plus a
// token_set flag.
func (c SIEMConfig) Masked() map[string]any {
	return map[string]any{
		"kind": c.Kind, "url": c.URL, "insecure": c.Insecure,
		"alert_search": c.AlertSearch, "event_search": c.EventSearch,
		"lookback_min": c.LookbackMin, "window_min": c.WindowMin,
		"token_set": c.Token != "",
	}
}

// FindingHost derives a SIEM-searchable target from a finding: the host of its
// first anchored asset (domain / IP / URL host). Empty when none is resolvable.
func FindingHost(pg *db.DB, f *db.DBFinding) string {
	if len(f.AssetIDs) == 0 {
		return ""
	}
	list, err := pg.Assets().GetByIDs(f.AssetIDs)
	if err != nil {
		return ""
	}
	byID := map[int64]*db.Asset{}
	for _, a := range list {
		byID[a.ID] = a
	}
	for _, id := range f.AssetIDs {
		a := byID[id]
		if a == nil {
			continue
		}
		if a.Domain != "" {
			return a.Domain
		}
		if a.IP != "" {
			return a.IP
		}
		if a.URL != "" {
			if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
				return u.Hostname()
			}
		}
	}
	return ""
}

// CheckFinding queries the configured SIEM for the activity behind a finding and
// returns a verdict (not yet persisted): no config or no target host =>
// inconclusive; an alert-search hit => detected; an event-search hit => logged;
// nothing => not_detected; a query error => inconclusive.
func CheckFinding(ctx context.Context, pg *db.DB, f *db.DBFinding) db.FindingDetection {
	fd := db.FindingDetection{FindingID: f.ID, Source: "splunk", Status: db.DetectionInconclusive}
	cfg := LoadSIEMConfig(pg)
	if cfg.URL == "" {
		fd.Note = "no SIEM configured (System settings > Purple team)"
		return fd
	}
	host := FindingHost(pg, f)
	if host == "" {
		fd.Note = "finding has no resolvable target host to search for"
		return fd
	}
	q := siem.NewSplunk(siem.Config{Kind: "splunk", URL: cfg.URL, Token: cfg.Token, Insecure: cfg.Insecure})
	earliest := f.CreatedAt.Add(-time.Duration(cfg.LookbackMin) * time.Minute)
	latest := f.CreatedAt.Add(time.Duration(cfg.WindowMin) * time.Minute)
	sub := func(tmpl string) string { return strings.ReplaceAll(tmpl, "{host}", host) }

	if strings.TrimSpace(cfg.AlertSearch) != "" {
		if h, err := q.Search(ctx, sub(cfg.AlertSearch), earliest, latest); err != nil {
			fd.Note = "alert search failed: " + err.Error()
			return fd
		} else if h.Count > 0 {
			fd.Status, fd.Query = db.DetectionDetected, sub(cfg.AlertSearch)
			setDetTime(&fd, h)
			fd.Note = "SIEM alert matched the finding window"
			return fd
		}
	}
	h, err := q.Search(ctx, sub(cfg.EventSearch), earliest, latest)
	if err != nil {
		fd.Note = "event search failed: " + err.Error()
		return fd
	}
	fd.Query = sub(cfg.EventSearch)
	if h.Count > 0 {
		fd.Status = db.DetectionLogged
		setDetTime(&fd, h)
		fd.Note = "raw events present, no alert matched"
	} else {
		fd.Status = db.DetectionNotDetected
		fd.Note = "no events in the SIEM for this host and window"
	}
	return fd
}

func setDetTime(fd *db.FindingDetection, h siem.Hits) {
	if h.HasTime {
		t := h.First
		fd.DetectedAt = &t
	}
}

// RecordDetection persists a verdict, filling dwell-time latency from the
// finding's creation time when the verdict carries an event time. Shared by the
// HTTP evidence store and the MCP tools so both compute latency the same way.
func RecordDetection(pg *db.DB, fd db.FindingDetection) (int64, error) {
	if fd.DetectedAt != nil && fd.LatencyMs == nil {
		if created, ok, err := pg.FindingCreatedAt(fd.FindingID); err == nil && ok {
			ms := fd.DetectedAt.Sub(created).Milliseconds()
			fd.LatencyMs = &ms
		}
	}
	return pg.AddFindingDetection(fd)
}

// SuggestSigma builds a starting Sigma detection rule for a finding, keyed on its
// target host and tagged with its ATT&CK techniques. The "close the loop" step
// after a missed detection.
func SuggestSigma(pg *db.DB, f *db.DBFinding) string {
	return sigma.Generate(sigma.Input{
		FindingID:  f.ID,
		Title:      f.Name,
		Summary:    f.Summary,
		Host:       FindingHost(pg, f),
		VulnClass:  f.VulnClass,
		Severity:   f.Severity,
		Techniques: f.ATTACK,
	})
}
