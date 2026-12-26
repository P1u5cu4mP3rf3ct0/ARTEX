package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
)

// Altas de assets. Cada tool mapea a un Upsert* de db/assets.go (idempotentes:
// reinsertar el mismo asset lo actualiza). task_id liga el asset a una tarea.

func insertRootDomainTool(d *db.DB) Tool {
	return Tool{
		Name:        "insert_root_domain",
		Description: "Da de alta (o actualiza) un dominio raíz. Devuelve el id del asset.",
		InputSchema: objSchema(map[string]any{
			"domain":  map[string]any{"type": "string"},
			"icp":     map[string]any{"type": "string", "description": "registro ICP (opcional)"},
			"task_id": map[string]any{"type": "integer"},
		}, "domain"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Domain string `json:"domain"`
				ICP    string `json:"icp"`
				TaskID int64  `json:"task_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.Domain == "" {
				return "", fmt.Errorf("falta 'domain'")
			}
			id, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: in.Domain, ICP: in.ICP, TaskID: in.TaskID})
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"asset_id": id, "type": "root_domain", "domain": in.Domain})
		},
	}
}

func insertSubdomainTool(d *db.DB) Tool {
	return Tool{
		Name:        "insert_subdomain",
		Description: "Da de alta (o actualiza) un subdominio, con tipo y valores de registro DNS opcionales.",
		InputSchema: objSchema(map[string]any{
			"domain":       map[string]any{"type": "string"},
			"record_type":  map[string]any{"type": "string", "description": "A, CNAME, ..."},
			"record_value": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"icp":          map[string]any{"type": "string"},
			"task_id":      map[string]any{"type": "integer"},
		}, "domain"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				Domain      string   `json:"domain"`
				RecordType  string   `json:"record_type"`
				RecordValue []string `json:"record_value"`
				ICP         string   `json:"icp"`
				TaskID      int64    `json:"task_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.Domain == "" {
				return "", fmt.Errorf("falta 'domain'")
			}
			id, err := d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{
				Domain: in.Domain, RecordType: in.RecordType, RecordValue: in.RecordValue, ICP: in.ICP, TaskID: in.TaskID,
			})
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"asset_id": id, "type": "subdomain", "domain": in.Domain})
		},
	}
}

func insertIPTool(d *db.DB) Tool {
	return Tool{
		Name:        "insert_ip",
		Description: "Da de alta (o actualiza) una IP, con dominios asociados y puertos/servicios abiertos.",
		InputSchema: objSchema(map[string]any{
			"ip":            map[string]any{"type": "string"},
			"bound_domains": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"open_ports": map[string]any{"type": "array", "items": objSchema(map[string]any{
				"port":    map[string]any{"type": "integer"},
				"service": map[string]any{"type": "string"},
			}, "port")},
			"task_id": map[string]any{"type": "integer"},
		}, "ip"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				IP           string           `json:"ip"`
				BoundDomains []string         `json:"bound_domains"`
				OpenPorts    []db.PortService `json:"open_ports"`
				TaskID       int64            `json:"task_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.IP == "" {
				return "", fmt.Errorf("falta 'ip'")
			}
			id, err := d.Assets().UpsertIP(db.UpsertIPReq{
				IP: in.IP, BoundDomains: in.BoundDomains, OpenPorts: in.OpenPorts, TaskID: in.TaskID,
			})
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"asset_id": id, "type": "ip", "ip": in.IP})
		},
	}
}

func insertHTTPServiceTool(d *db.DB) Tool {
	return Tool{
		Name:        "insert_http_service",
		Description: "Da de alta (o actualiza) un servicio HTTP(S) por URL, con tecnologías, código de estado y título opcionales.",
		InputSchema: objSchema(map[string]any{
			"url":          map[string]any{"type": "string"},
			"technologies": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"status_code":  map[string]any{"type": "integer"},
			"page_title":   map[string]any{"type": "string"},
			"ip":           map[string]any{"type": "string"},
			"task_id":      map[string]any{"type": "integer"},
		}, "url"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				URL          string   `json:"url"`
				Technologies []string `json:"technologies"`
				StatusCode   *int     `json:"status_code"`
				PageTitle    string   `json:"page_title"`
				IP           string   `json:"ip"`
				TaskID       int64    `json:"task_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.URL == "" {
				return "", fmt.Errorf("falta 'url'")
			}
			id, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: in.URL, Technologies: in.Technologies, StatusCode: in.StatusCode,
				PageTitle: in.PageTitle, IP: in.IP, TaskID: in.TaskID,
			})
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"asset_id": id, "type": "http_service", "url": in.URL})
		},
	}
}

func insertEndpointTool(d *db.DB) Tool {
	return Tool{
		Name:        "insert_endpoint",
		Description: "Da de alta (o actualiza) un endpoint (URL + método), con parámetros opcionales.",
		InputSchema: objSchema(map[string]any{
			"url":     map[string]any{"type": "string"},
			"method":  map[string]any{"type": "string", "description": "GET, POST, ..."},
			"ip":      map[string]any{"type": "string"},
			"task_id": map[string]any{"type": "integer"},
		}, "url"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var in struct {
				URL    string `json:"url"`
				Method string `json:"method"`
				IP     string `json:"ip"`
				TaskID int64  `json:"task_id"`
			}
			if err := decodeArgs(raw, &in); err != nil {
				return "", err
			}
			if in.URL == "" {
				return "", fmt.Errorf("falta 'url'")
			}
			id, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{
				URL: in.URL, Method: in.Method, IP: in.IP, TaskID: in.TaskID,
			})
			if err != nil {
				return "", err
			}
			return jsonOut(map[string]any{"asset_id": id, "type": "endpoint", "url": in.URL})
		},
	}
}
