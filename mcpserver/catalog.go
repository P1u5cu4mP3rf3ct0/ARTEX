package mcpserver

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Options configura el arranque del servidor MCP.
type Options struct {
	Stdio     bool   // transporte stdio (lo lanza Claude Code)
	HTTPAddr  string // dirección HTTP, p. ej. "127.0.0.1:8789" (vacío = sin HTTP)
	Bearer    string // token Bearer para el transporte HTTP (vacío = sin auth)
	HTTPPath  string // ruta HTTP (por defecto "/mcp")
	DataDir   string // directorio de datos (para abrir el almacén de tráfico en lectura)
	ProxyAddr string // dirección del proxy de grabación (no se arranca en modo MCP)
	Version   string // versión de build, para serverInfo
}

// Run abre la base de datos, construye el catálogo y sirve MCP por el transporte
// elegido. Reutiliza la MISMA base de datos y lógica que el modo autónomo: aquí
// ARTEX no llama a ningún LLM — el cerebro es Claude Code vía MCP.
func Run(ctx context.Context, opts Options) error {
	dsn, source, err := config.PostgresDSN()
	if err != nil {
		return fmt.Errorf("resolver DSN de PostgreSQL: %w", err)
	}
	log.Printf("[mcp] base de datos: %s", source)

	database, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("abrir base de datos: %w", err)
	}
	defer database.Close()

	// Almacén de tráfico en LECTURA: abrimos el índice/blobs existentes sin
	// arrancar el proxy (Start() no se llama). Así las tools de tráfico pueden
	// leer lo capturado por el proxy que corre aparte. Si no hay datos todavía,
	// las consultas devuelven vacío.
	var tr *traffic.Traffic
	if opts.DataDir != "" {
		t, terr := traffic.Open(filepath.Join(opts.DataDir, "traffic"), opts.ProxyAddr)
		if terr != nil {
			log.Printf("[mcp] tráfico no disponible (%v): las tools traffic_* devolverán error", terr)
		} else {
			tr = t
			defer tr.Close()
		}
	}

	srv := NewServer("artex", opts.Version)
	for _, t := range BuildCatalog(database, tr) {
		srv.Register(t)
	}

	switch {
	case opts.Stdio:
		log.Printf("[mcp] servidor MCP por stdio listo (conéctalo desde Claude Code)")
		return srv.ServeStdio(ctx, os.Stdin, os.Stdout)
	case opts.HTTPAddr != "":
		return srv.ServeHTTP(ctx, opts.HTTPAddr, opts.Bearer, opts.HTTPPath)
	default:
		return fmt.Errorf("elige un transporte: --stdio o --http <addr>")
	}
}

// BuildCatalog devuelve las herramientas MCP cableadas a la capa db y al almacén
// de tráfico. Cubre un engagement completo en modo MCP: orientación, alta y
// consulta de assets, el ciclo de findings, y lectura de tráfico/evidencia.
// Añadir una herramienta = añadir una entrada aquí + su handler.
func BuildCatalog(d *db.DB, tr *traffic.Traffic) []Tool {
	tools := []Tool{
		// Orientación
		graphOverviewTool(d),
		// Assets — lectura
		listAssetsTool(d),
		// Assets — alta
		insertRootDomainTool(d),
		insertSubdomainTool(d),
		insertIPTool(d),
		insertHTTPServiceTool(d),
		insertEndpointTool(d),
		// Findings
		listFindingsTool(d),
		getFindingTool(d),
		reportFindingTool(d),
		setFindingStatusTool(d),
		// Purple team — cobertura de detección
		recordDetectionTool(d),
		checkDetectionTool(d),
		suggestSigmaTool(d),
		// Evidencia (lectura del binding finding↔tráfico)
		getFindingTrafficTool(d),
		// Tráfico — lectura
		trafficHostsTool(tr),
		trafficSearchTool(tr),
		trafficGetTool(tr),
	}
	return tools
}

// objSchema es un ayudante para construir inputSchema JSON-Schema de objeto.
func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}
