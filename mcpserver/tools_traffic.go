package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// errNoTraffic indica que el almacén de tráfico no está disponible (no se pasó
// --data o no se pudo abrir). Las tools de tráfico lo devuelven como error claro.
func errNoTraffic() (string, error) {
	return "", fmt.Errorf("almacén de tráfico no disponible: arranca serve-mcp con --data <dir> apuntando al directorio de datos de ARTEX")
}

func trafficHostsTool(tr *traffic.Traffic) Tool {
	return Tool{
		Name:        "traffic_hosts",
		Description: "Lista los hosts con tráfico capturado y su número de intercambios.",
		InputSchema: objSchema(map[string]any{}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			if tr == nil {
				return errNoTraffic()
			}
			hosts, err := tr.Hosts()
			if err != nil {
				return "", err
			}
			return jsonOut(hosts)
		},
	}
}

func trafficSearchTool(tr *traffic.Traffic) Tool {
	return Tool{
		Name:        "traffic_search",
		Description: "Busca intercambios HTTP capturados por host (paginado). Devuelve metadatos (id, método, URL, estado). Usa traffic_get con el id para ver request/response completos.",
		InputSchema: objSchema(map[string]any{
			"host": map[string]any{"type": "string", "description": "host a filtrar (vacío = todos)"},
			"page": map[string]any{"type": "integer", "description": "página (por defecto 1)"},
			"size": map[string]any{"type": "integer", "description": "tamaño de página (por defecto 50)"},
		}),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			if tr == nil {
				return errNoTraffic()
			}
			var in struct {
				Host string `json:"host"`
				Page int    `json:"page"`
				Size int    `json:"size"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.Page <= 0 {
				in.Page = 1
			}
			if in.Size <= 0 {
				in.Size = 50
			}
			rows, err := tr.Search(in.Host, in.Page, in.Size)
			if err != nil {
				return "", err
			}
			return jsonOut(rows)
		},
	}
}

func trafficGetTool(tr *traffic.Traffic) Tool {
	return Tool{
		Name:        "traffic_get",
		Description: "Devuelve el request y la response completos de un intercambio capturado, por su id (obtenido de traffic_search).",
		InputSchema: objSchema(map[string]any{
			"id": map[string]any{"type": "string", "description": "id del intercambio"},
		}, "id"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			if tr == nil {
				return errNoTraffic()
			}
			var in struct {
				ID string `json:"id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.ID == "" {
				return "", fmt.Errorf("falta 'id'")
			}
			req, resp, err := tr.Get(in.ID)
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"id": in.ID, "request": req, "response": resp})
		},
	}
}

// getFindingTrafficTool lee el tráfico de evidencia ligado a un finding.
// (El alta de bindings pasa por un flujo transaccional aparte en db/server y se
//
//	expondrá como tool de escritura en un incremento posterior.)
func getFindingTrafficTool(d *db.DB) Tool {
	return Tool{
		Name:        "get_finding_traffic",
		Description: "Devuelve el tráfico de evidencia (bindings request/response) ligado a un finding.",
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
			out, err := d.GetFindingTraffic(ctx, in.FindingID)
			if err != nil {
				return "", err
			}
			return jsonOut(out)
		},
	}
}
