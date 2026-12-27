package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/secret"
	"github.com/Autumn-27/artex/siem"
)

// recordFindingDetection is the manual/assisted purple-team entry: record whether
// the blue team saw the activity behind a finding. POST /api/exploration/findings/{id}/detection
func (s *Server) recordFindingDetection(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status     string `json:"status"`
		Source     string `json:"source"`
		DetectedAt string `json:"detected_at"`
		Query      string `json:"query"`
		Sigma      string `json:"sigma"`
		Note       string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !db.ValidDetectionStatus(body.Status) {
		writeErr(w, 400, "status must be one of: detected | logged | not_detected | inconclusive")
		return
	}
	if f, err := s.m.pg.GetFinding(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	source := strings.TrimSpace(body.Source)
	if source == "" {
		source = "manual"
	}
	fd := db.FindingDetection{FindingID: id, Status: body.Status, Source: source, Query: body.Query, Sigma: body.Sigma, Note: body.Note}
	if ts := strings.TrimSpace(body.DetectedAt); ts != "" {
		when, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			writeErr(w, 400, "detected_at must be RFC3339")
			return
		}
		fd.DetectedAt = &when
	}
	newID, err := s.evidenceStore().RecordDetection(r.Context(), fd)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": newID, "status": body.Status})
}

// TechniqueCoverage is one ATT&CK technique's detection coverage across findings.
type TechniqueCoverage struct {
	Technique string `json:"technique"`
	Findings  int    `json:"findings"`
	Detected  int    `json:"detected"` // detected or logged (blue team had some visibility)
}

// PurpleCoverage is the purple-team summary: how many confirmed findings the blue
// team detected, and the ATT&CK techniques most often invisible to it.
type PurpleCoverage struct {
	TotalFindings int                 `json:"total_findings"`
	ByStatus      map[string]int      `json:"by_status"` // detected|logged|not_detected|inconclusive|unknown
	Techniques    []TechniqueCoverage `json:"techniques"`
}

// purpleCoverage aggregates detection coverage over findings. GET /api/purple/coverage[?task=<id>]
func (s *Server) purpleCoverage(w http.ResponseWriter, r *http.Request) {
	var findings []*db.DBFinding
	var err error
	if taskID := strings.TrimSpace(r.URL.Query().Get("task")); taskID != "" {
		if t := s.m.ResolveTask(taskID); t != nil {
			findings, err = s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
		}
	} else {
		findings, err = s.m.pg.ListFindings(5000)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	latest, err := s.m.pg.LatestDetections(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov := PurpleCoverage{TotalFindings: len(findings), ByStatus: map[string]int{}}
	type tc struct{ findings, detected int }
	techs := map[string]*tc{}
	for _, f := range findings {
		status := "unknown"
		visible := false
		if d, ok := latest[f.ID]; ok {
			status = d.Status
			visible = d.Status == db.DetectionDetected || d.Status == db.DetectionLogged
		}
		cov.ByStatus[status]++
		for _, technique := range f.ATTACK {
			if techs[technique] == nil {
				techs[technique] = &tc{}
			}
			techs[technique].findings++
			if visible {
				techs[technique].detected++
			}
		}
	}
	for id, t := range techs {
		cov.Techniques = append(cov.Techniques, TechniqueCoverage{Technique: id, Findings: t.findings, Detected: t.detected})
	}
	sortTechniqueCoverage(cov.Techniques)
	writeJSON(w, 200, cov)
}

// sortTechniqueCoverage orders by most findings, then technique id, so the most
// exercised techniques (and the biggest blind spots) surface first.
func sortTechniqueCoverage(ts []TechniqueCoverage) {
	for i := 1; i < len(ts); i++ {
		for j := i; j > 0 && (ts[j].Findings > ts[j-1].Findings || (ts[j].Findings == ts[j-1].Findings && ts[j].Technique < ts[j-1].Technique)); j-- {
			ts[j], ts[j-1] = ts[j-1], ts[j]
		}
	}
}

// --- SIEM configuration (settings-backed) ---

const settingSIEMConfig = "siem_config"

// siemConfig is the stored SIEM connection + the SPL templates used to check a
// finding. {host} in a template is replaced with the finding's target host. The
// token is encrypted at rest and never returned to the UI.
type siemConfig struct {
	Kind        string `json:"kind"`
	URL         string `json:"url"`
	Token       string `json:"token,omitempty"`
	Insecure    bool   `json:"insecure"`
	AlertSearch string `json:"alert_search"` // optional; hits here => detected
	EventSearch string `json:"event_search"` // optional; hits here => logged (default index=* {host})
	LookbackMin int    `json:"lookback_min"`
	WindowMin   int    `json:"window_min"`
}

func (s *Server) loadSIEMConfig() siemConfig {
	var c siemConfig
	if v, ok, _ := s.m.pg.GetSetting(settingSIEMConfig); ok && v != "" {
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

// getSIEMConfig returns the SIEM config with the token masked (token_set only).
func (s *Server) getSIEMConfig(w http.ResponseWriter, r *http.Request) {
	c := s.loadSIEMConfig()
	writeJSON(w, 200, map[string]any{
		"kind": c.Kind, "url": c.URL, "insecure": c.Insecure,
		"alert_search": c.AlertSearch, "event_search": c.EventSearch,
		"lookback_min": c.LookbackMin, "window_min": c.WindowMin,
		"token_set": c.Token != "",
	})
}

// putSIEMConfig saves the SIEM config. An empty token keeps the stored one (the UI
// never sees it); a new token is encrypted at rest.
func (s *Server) putSIEMConfig(w http.ResponseWriter, r *http.Request) {
	var in siemConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(in.Token) == "" {
		in.Token = s.loadSIEMConfig().Token // preserve existing on empty
	}
	in.Token = secret.Enc(in.Token)
	raw, _ := json.Marshal(in)
	if err := s.m.pg.SetSetting(settingSIEMConfig, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.getSIEMConfig(w, r)
}

// checkFindingDetection queries the configured SIEM for the activity behind a
// finding and records the result. POST /api/exploration/findings/{id}/detection/check
func (s *Server) listFindingDetections(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	list, err := s.m.pg.ListFindingDetections(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) checkFindingDetection(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	fd := s.runDetectionCheck(r.Context(), f)
	newID, err := s.evidenceStore().RecordDetection(r.Context(), fd)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": newID, "status": fd.Status, "note": fd.Note})
}

// runDetectionCheck is the SIEM logic, split out so it is testable: no config or
// no target host => inconclusive; an alert-search hit => detected; an event-search
// hit => logged; nothing => not_detected; a query error => inconclusive.
func (s *Server) runDetectionCheck(ctx context.Context, f *db.DBFinding) db.FindingDetection {
	fd := db.FindingDetection{FindingID: f.ID, Source: "splunk", Status: db.DetectionInconclusive}
	cfg := s.loadSIEMConfig()
	if cfg.URL == "" {
		fd.Note = "no SIEM configured (System settings > Purple team)"
		return fd
	}
	host := s.findingHost(f)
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

// findingHost derives a SIEM-searchable target from a finding: the host of its
// first anchored asset (domain / IP / URL host). Empty when none is resolvable.
func (s *Server) findingHost(f *db.DBFinding) string {
	assets := s.resolveAssetIDs(f.AssetIDs)
	for _, id := range f.AssetIDs {
		a := assets[id]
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
