package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/purple"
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
	cov := PurpleCoverage{TotalFindings: len(findings), ByStatus: map[string]int{}, Techniques: []TechniqueCoverage{}}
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

// getSIEMConfig returns the SIEM config with the token masked (token_set only).
func (s *Server) getSIEMConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, purple.LoadSIEMConfig(s.m.pg).Masked())
}

// putSIEMConfig saves the SIEM config. An empty token keeps the stored one (the UI
// never sees it); a new token is encrypted at rest.
func (s *Server) putSIEMConfig(w http.ResponseWriter, r *http.Request) {
	var in purple.SIEMConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := purple.SaveSIEMConfig(s.m.pg, in); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.getSIEMConfig(w, r)
}

// checkFindingDetection queries the configured SIEM for the activity behind a
// finding and records the result. POST /api/exploration/findings/{id}/detection/check
func (s *Server) suggestFindingSigma(w http.ResponseWriter, r *http.Request) {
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
	writeJSON(w, 200, map[string]any{"sigma": purple.SuggestSigma(s.m.pg, f)})
}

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
	fd := purple.CheckFinding(r.Context(), s.m.pg, f)
	newID, err := s.evidenceStore().RecordDetection(r.Context(), fd)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": newID, "status": fd.Status, "note": fd.Note})
}
