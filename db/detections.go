package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Detection statuses: whether the blue team (a SIEM) saw the offensive action
// behind a finding.
const (
	DetectionDetected     = "detected"     // an alert / notable event fired
	DetectionLogged       = "logged"       // raw events present, but no alert
	DetectionNotDetected  = "not_detected" // nothing in the SIEM
	DetectionInconclusive = "inconclusive" // could not check (no SIEM / query failed)
)

// ValidDetectionStatus reports whether s is a known detection status.
func ValidDetectionStatus(s string) bool {
	switch s {
	case DetectionDetected, DetectionLogged, DetectionNotDetected, DetectionInconclusive:
		return true
	}
	return false
}

// FindingDetection is one blue-team visibility result for a finding. A finding
// may accumulate several (e.g. a manual assessment, then a SIEM auto-check).
type FindingDetection struct {
	ID         int64      `json:"id"`
	FindingID  int64      `json:"finding_id,string"`
	Status     string     `json:"status"`
	Source     string     `json:"source"`                // splunk | manual | ...
	DetectedAt *time.Time `json:"detected_at,omitempty"` // first alert/event time, when known
	LatencyMs  *int64     `json:"latency_ms,omitempty"`  // DetectedAt - finding time, when known
	Query      string     `json:"query,omitempty"`       // the SIEM query used
	Sigma      string     `json:"sigma,omitempty"`       // suggested detection rule (Sigma YAML)
	Note       string     `json:"note,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

const detectionCols = `id, finding_id, status, source, detected_at, latency_ms, query, sigma, note, created_at`

func scanDetection(sc interface{ Scan(...any) error }) (FindingDetection, error) {
	var d FindingDetection
	err := sc.Scan(&d.ID, &d.FindingID, &d.Status, &d.Source, &d.DetectedAt, &d.LatencyMs, &d.Query, &d.Sigma, &d.Note, &d.CreatedAt)
	return d, err
}

// AddFindingDetection records one detection result. The finding must exist
// (foreign key); returns the new row id.
func (d *DB) AddFindingDetection(fd FindingDetection) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO finding_detections(finding_id, status, source, detected_at, latency_ms, query, sigma, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		fd.FindingID, fd.Status, fd.Source, fd.DetectedAt, fd.LatencyMs, fd.Query, fd.Sigma, fd.Note).Scan(&id)
	return id, err
}

// ListFindingDetections returns a finding's detection results, newest first.
func (d *DB) ListFindingDetections(findingID int64) ([]FindingDetection, error) {
	rows, err := d.Query(`SELECT `+detectionCols+` FROM finding_detections WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingDetection
	for rows.Next() {
		fd, err := scanDetection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, fd)
	}
	return out, rows.Err()
}

// LatestDetections maps finding id -> its most recent detection, for a set of
// findings, so the list/coverage views show one current status per finding
// without an N+1 query. Only the newest row per finding is returned.
func (d *DB) LatestDetections(findingIDs []int64) (map[int64]FindingDetection, error) {
	out := map[int64]FindingDetection{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	ph := make([]string, len(findingIDs))
	args := make([]any, len(findingIDs))
	for i, id := range findingIDs {
		ph[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	rows, err := d.Query(`SELECT DISTINCT ON (finding_id) `+detectionCols+`
FROM finding_detections WHERE finding_id IN (`+strings.Join(ph, ",")+`) ORDER BY finding_id, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		fd, err := scanDetection(rows)
		if err != nil {
			return nil, err
		}
		out[fd.FindingID] = fd
	}
	return out, rows.Err()
}

// FindingCreatedAt returns a finding's creation time, used to derive detection
// latency. ok=false when the finding does not exist.
func (d *DB) FindingCreatedAt(findingID int64) (t time.Time, ok bool, err error) {
	err = d.QueryRow(`SELECT created_at FROM findings WHERE id=$1`, findingID).Scan(&t)
	if err == sql.ErrNoRows {
		return time.Time{}, false, nil
	}
	return t, err == nil, err
}
