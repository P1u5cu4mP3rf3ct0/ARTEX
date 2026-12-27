package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
)

// jsonOut serializa v a JSON indentado para devolverlo como texto de la tool.
func jsonOut(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// decodeArgs vuelca los argumentos crudos en dst (un *struct). Argumentos
// vacíos se tratan como objeto vacío.
func decodeArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// --- graph_overview ---------------------------------------------------------

func graphOverviewTool(d *db.DB) Tool {
	return Tool{
		Name:        "graph_overview",
		Description: "Orientación del engagement: tareas, estadísticas de findings y recuento de assets por tipo. Llámala al empezar o al retomar para situarte.",
		InputSchema: objSchema(map[string]any{}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			tasks, err := d.ListTasks()
			if err != nil {
				return "", fmt.Errorf("listar tareas: %w", err)
			}
			type taskView struct {
				ID          int64  `json:"id"`
				Name        string `json:"name,omitempty"`
				Description string `json:"description,omitempty"`
				Goal        string `json:"goal,omitempty"`
				Status      string `json:"status"`
			}
			tv := make([]taskView, 0, len(tasks))
			for _, t := range tasks {
				tv = append(tv, taskView{ID: t.ID, Name: t.Name, Description: t.Description, Goal: t.Goal, Status: t.Status})
			}
			stats, err := d.FindingStats()
			if err != nil {
				return "", fmt.Errorf("estadísticas de findings: %w", err)
			}
			assetCounts, err := d.Assets().CountsByType()
			if err != nil {
				return "", fmt.Errorf("recuento de assets: %w", err)
			}
			return jsonOut(map[string]any{
				"tasks":         tv,
				"finding_stats": stats,
				"asset_counts":  assetCounts,
			})
		},
	}
}

// --- list_assets ------------------------------------------------------------

func listAssetsTool(d *db.DB) Tool {
	return Tool{
		Name:        "list_assets",
		Description: "Lista assets. Sin 'type' devuelve el recuento por tipo; con 'type' devuelve los assets de ese tipo (paginado con limit/offset).",
		InputSchema: objSchema(map[string]any{
			"type":   map[string]any{"type": "string", "description": "tipo de asset (vacío = recuento por tipo)"},
			"limit":  map[string]any{"type": "integer", "description": "máx. resultados (por defecto 50)"},
			"offset": map[string]any{"type": "integer", "description": "desplazamiento de paginación"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Type   string `json:"type"`
				Limit  int    `json:"limit"`
				Offset int    `json:"offset"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.Type == "" {
				counts, err := d.Assets().CountsByType()
				if err != nil {
					return "", err
				}
				return jsonOut(map[string]any{"asset_counts": counts})
			}
			if in.Limit <= 0 {
				in.Limit = 50
			}
			assets, err := d.Assets().QueryByType(in.Type, in.Limit, in.Offset)
			if err != nil {
				return "", err
			}
			return jsonOut(assets)
		},
	}
}

// --- list_findings ----------------------------------------------------------

func listFindingsTool(d *db.DB) Tool {
	return Tool{
		Name:        "list_findings",
		Description: "Lista los findings más recientes (limit por defecto 50).",
		InputSchema: objSchema(map[string]any{
			"limit": map[string]any{"type": "integer", "description": "máx. findings (por defecto 50)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Limit int `json:"limit"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.Limit <= 0 {
				in.Limit = 50
			}
			findings, err := d.ListFindings(in.Limit)
			if err != nil {
				return "", err
			}
			return jsonOut(findings)
		},
	}
}

// --- get_finding ------------------------------------------------------------

func getFindingTool(d *db.DB) Tool {
	return Tool{
		Name:        "get_finding",
		Description: "Devuelve un finding completo por id, incluido su informe Markdown.",
		InputSchema: objSchema(map[string]any{
			"id": map[string]any{"type": "integer", "description": "id del finding"},
		}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.ID == 0 {
				return "", fmt.Errorf("falta 'id'")
			}
			f, err := d.GetFinding(in.ID)
			if err != nil {
				return "", err
			}
			return jsonOut(f)
		},
	}
}

// --- report_finding ---------------------------------------------------------

func reportFindingTool(d *db.DB) Tool {
	return Tool{
		Name:        "report_finding",
		Description: "Registra un finding. 'severity' debe ser critical|high|medium|low. task_id/node_id deben referenciar filas existentes (0 si no aplica). asset_ids liga el finding a assets.",
		InputSchema: objSchema(map[string]any{
			"severity":    map[string]any{"type": "string", "enum": []string{"critical", "high", "medium", "low"}},
			"name":        map[string]any{"type": "string", "description": "título legible del hallazgo"},
			"summary":     map[string]any{"type": "string"},
			"vuln_class":  map[string]any{"type": "string", "description": "clase de vulnerabilidad, p. ej. idor, sqli"},
			"evidence":    map[string]any{"type": "string"},
			"worker":      map[string]any{"type": "string", "description": "origen del hallazgo"},
			"task_id":     map[string]any{"type": "integer"},
			"node_id":     map[string]any{"type": "integer"},
			"asset_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"cvss_vector": map[string]any{"type": "string", "description": "Optional CVSS v3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H; the base score is computed from it"},
			"cwe":         map[string]any{"type": "string", "description": "Optional CWE id, e.g. CWE-89"},
			"attack":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional MITRE ATT&CK technique ids, e.g. [\"T1190\"]"},
		}, "severity", "name", "summary"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Severity   string   `json:"severity"`
				Name       string   `json:"name"`
				Summary    string   `json:"summary"`
				VulnClass  string   `json:"vuln_class"`
				Evidence   string   `json:"evidence"`
				Worker     string   `json:"worker"`
				TaskID     int64    `json:"task_id"`
				NodeID     int64    `json:"node_id"`
				AssetIDs   []int64  `json:"asset_ids"`
				CVSSVector string   `json:"cvss_vector"`
				CWE        string   `json:"cwe"`
				Attack     []string `json:"attack"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if !db.ValidSeverity(in.Severity) {
				return "", fmt.Errorf("severity inválida %q (usa critical|high|medium|low)", in.Severity)
			}
			if in.Name == "" || in.Summary == "" {
				return "", fmt.Errorf("'name' y 'summary' son obligatorios")
			}
			if in.Worker == "" {
				in.Worker = "claude-code-mcp"
			}
			class := db.ClassifyFinding(in.CVSSVector, in.CWE, in.Attack)
			id, err := d.AddFinding(in.TaskID, in.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, in.AssetIDs, class)
			if err != nil {
				return "", err
			}
			telemetry.RecordFinding(ctx, in.Severity)
			return jsonOut(map[string]any{"finding_id": id, "status": "created"})
		},
	}
}

// --- set_finding_status -----------------------------------------------------

func setFindingStatusTool(d *db.DB) Tool {
	return Tool{
		Name:        "set_finding_status",
		Description: "Cambia el estado de triage de un finding: pending|in_progress|confirmed|resolved|fixed|false_positive|ignored|duplicate|risk_accepted.",
		InputSchema: objSchema(map[string]any{
			"id":     map[string]any{"type": "integer"},
			"status": map[string]any{"type": "string"},
		}, "id", "status"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				ID     int64  `json:"id"`
				Status string `json:"status"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.ID == 0 {
				return "", fmt.Errorf("falta 'id'")
			}
			if !db.ValidFindingStatus(in.Status) {
				return "", fmt.Errorf("estado inválido %q", in.Status)
			}
			n, err := d.SetFindingStatus(in.ID, in.Status)
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"finding_id": in.ID, "status": in.Status, "rows_updated": n})
		},
	}
}
