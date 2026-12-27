package server

import (
	"encoding/json"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Report branding is settings-backed so the deliverable report carries the
// assessor's identity (org, client, accent, logo) without rebuilding per call.
const settingReportBrand = "report_brand"

func (s *Server) loadReportBrand() report.Brand {
	var b report.Brand
	if v, ok, _ := s.m.pg.GetSetting(settingReportBrand); ok && v != "" {
		_ = json.Unmarshal([]byte(v), &b)
	}
	return b
}

func (s *Server) getReportBrand(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.loadReportBrand())
}

func (s *Server) putReportBrand(w http.ResponseWriter, r *http.Request) {
	var in report.Brand
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	raw, _ := json.Marshal(in)
	if err := s.m.pg.SetSetting(settingReportBrand, string(raw)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, in)
}

// taskDetectionStats returns how many of a task's findings have a detection
// verdict and how many the blue team saw (detected or logged) — the purple-team
// line in the report's executive summary.
func (s *Server) taskDetectionStats(taskID string) (seen, checked int) {
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: taskID}, nil)
	if err != nil || len(findings) == 0 {
		return 0, 0
	}
	ids := make([]int64, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	latest, err := s.m.pg.LatestDetections(ids)
	if err != nil {
		return 0, 0
	}
	for _, d := range latest {
		checked++
		if d.Status == db.DetectionDetected || d.Status == db.DetectionLogged {
			seen++
		}
	}
	return seen, checked
}

// getReportDelta compares a baseline task's findings against the current task's,
// classifying each as fixed / still-present / new — the retest report.
// GET /api/report/delta?task=<current>&baseline=<task>[&format=md]
func (s *Server) getReportDelta(w http.ResponseWriter, r *http.Request) {
	cur := s.m.ResolveTask(r.URL.Query().Get("task"))
	base := s.m.ResolveTask(r.URL.Query().Get("baseline"))
	if cur == nil || base == nil {
		writeErr(w, 400, "both task and baseline are required")
		return
	}
	curFindings, _ := cur.Store.ListByKind(db.KindFinding, 1000)
	baseFindings, _ := base.Store.ListByKind(db.KindFinding, 1000)
	rep := report.Delta(
		report.Input{Findings: baseFindings},
		report.Input{Findings: curFindings},
	)
	if r.URL.Query().Get("format") == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(report.DeltaMarkdown(rep)))
		return
	}
	writeJSON(w, 200, rep)
}
