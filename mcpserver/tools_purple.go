package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/purple"
)

// --- record_detection -------------------------------------------------------

// recordDetectionTool lets the autonomous loop log whether the blue team saw the
// activity behind a finding (purple team). Mirrors the agent's record_detection.
func recordDetectionTool(d *db.DB) Tool {
	return Tool{
		Name:        "record_detection",
		Description: "Registra si el equipo azul detectó la actividad tras un finding: status debe ser detected|logged|not_detected|inconclusive. 'detected_at' (RFC3339, opcional) fija la hora del evento para calcular el dwell time.",
		InputSchema: objSchema(map[string]any{
			"finding_id":  map[string]any{"type": "integer"},
			"status":      map[string]any{"type": "string", "enum": []string{"detected", "logged", "not_detected", "inconclusive"}},
			"source":      map[string]any{"type": "string", "description": "origen de la verificación, p. ej. splunk, edr, manual"},
			"detected_at": map[string]any{"type": "string", "description": "RFC3339, hora del primer evento/alerta observado"},
			"query":       map[string]any{"type": "string", "description": "consulta SIEM/regla que respalda la verificación"},
			"sigma":       map[string]any{"type": "string", "description": "regla Sigma sugerida para esta técnica, opcional"},
			"note":        map[string]any{"type": "string"},
		}, "finding_id", "status"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				FindingID  int64  `json:"finding_id"`
				Status     string `json:"status"`
				Source     string `json:"source"`
				DetectedAt string `json:"detected_at"`
				Query      string `json:"query"`
				Sigma      string `json:"sigma"`
				Note       string `json:"note"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.FindingID == 0 {
				return "", fmt.Errorf("falta 'finding_id'")
			}
			if !db.ValidDetectionStatus(in.Status) {
				return "", fmt.Errorf("status inválido %q (usa detected|logged|not_detected|inconclusive)", in.Status)
			}
			source := strings.TrimSpace(in.Source)
			if source == "" {
				source = "mcp"
			}
			fd := db.FindingDetection{FindingID: in.FindingID, Status: in.Status, Source: source, Query: in.Query, Sigma: in.Sigma, Note: in.Note}
			if ts := strings.TrimSpace(in.DetectedAt); ts != "" {
				when, err := time.Parse(time.RFC3339, ts)
				if err != nil {
					return "", fmt.Errorf("'detected_at' debe ser RFC3339")
				}
				fd.DetectedAt = &when
			}
			id, err := purple.RecordDetection(d, fd)
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"detection_id": id, "finding_id": in.FindingID, "status": in.Status})
		},
	}
}

// --- check_detection --------------------------------------------------------

// checkDetectionTool queries the configured SIEM for a finding's activity and
// records the verdict automatically (purple team, automated half).
func checkDetectionTool(d *db.DB) Tool {
	return Tool{
		Name:        "check_detection",
		Description: "Consulta el SIEM configurado (Ajustes > Purple team) por la actividad de un finding y registra el veredicto: alerta => detected, eventos => logged, nada => not_detected, sin config/host => inconclusive.",
		InputSchema: objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer"},
		}, "finding_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				FindingID int64 `json:"finding_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.FindingID == 0 {
				return "", fmt.Errorf("falta 'finding_id'")
			}
			f, err := d.GetFinding(in.FindingID)
			if err != nil {
				return "", err
			}
			if f == nil {
				return "", fmt.Errorf("finding %d no encontrado", in.FindingID)
			}
			fd := purple.CheckFinding(ctx, d, f)
			id, err := purple.RecordDetection(d, fd)
			if err != nil {
				return "", err
			}
			out := map[string]any{"detection_id": id, "finding_id": in.FindingID, "status": fd.Status, "note": fd.Note}
			if fd.Query != "" {
				out["query"] = fd.Query
			}
			return jsonOut(out)
		},
	}
}

// --- suggest_sigma ----------------------------------------------------------

// suggestSigmaTool returns a starting Sigma detection rule for a finding, so the
// loop can hand the blue team a rule to catch what it missed.
func suggestSigmaTool(d *db.DB) Tool {
	return Tool{
		Name:        "suggest_sigma",
		Description: "Genera una regla Sigma inicial (YAML) para un finding, basada en su host objetivo y sus técnicas ATT&CK. Es un andamiaje: el analista afina la selección con el indicador real.",
		InputSchema: objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer"},
		}, "finding_id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				FindingID int64 `json:"finding_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.FindingID == 0 {
				return "", fmt.Errorf("falta 'finding_id'")
			}
			f, err := d.GetFinding(in.FindingID)
			if err != nil {
				return "", err
			}
			if f == nil {
				return "", fmt.Errorf("finding %d no encontrado", in.FindingID)
			}
			return jsonOut(map[string]any{"finding_id": in.FindingID, "sigma": purple.SuggestSigma(d, f)})
		},
	}
}
