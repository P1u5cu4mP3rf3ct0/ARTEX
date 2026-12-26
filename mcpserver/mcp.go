// Package mcpserver expone ARTEX como un SERVIDOR MCP (Model Context Protocol),
// para que Claude Code —iniciado con tu suscripción Pro/Max vía `claude auth login`—
// sea el agente que conduce el engagement, sin API key.
//
// Es el espejo de lo que ya hace el proyecto en sentido cliente (mcphttp/,
// server/mcpdiscover.go, norma/mcp): aquí ARTEX HOSTEA las herramientas en vez
// de consumirlas. El protocolo (JSON-RPC 2.0) se implementa con la librería
// estándar, sin añadir dependencias.
//
// Transportes:
//   - stdio: Claude Code lanza `artex serve-mcp --stdio` como subproceso y habla
//     JSON-RPC por stdin/stdout, un mensaje JSON por línea.
//   - HTTP: `artex serve-mcp --http 127.0.0.1:8789` para clientes remotos, con
//     Bearer opcional. (Implementación JSON-POST simple; suficiente para la
//     mayoría de clientes. Streamable HTTP con SSE/sesiones queda como mejora.)
//
// IMPORTANTE: en modo stdio, stdout es el canal del protocolo. Nunca escribas
// nada que no sea JSON-RPC en stdout; los logs van a stderr.
package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/telemetry"
)

// protocolVersion es la versión de MCP que anunciamos si el cliente no pide otra.
const protocolVersion = "2025-06-18"

// --- Tipos JSON-RPC 2.0 -----------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"` // ausente/null => notificación (sin respuesta)
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Códigos de error JSON-RPC estándar.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// --- Herramientas -----------------------------------------------------------

// Tool es una herramienta MCP. Handler recibe los argumentos crudos (el objeto
// "arguments" de tools/call) y devuelve texto legible (JSON o resumen). Un error
// devuelto se traduce en un resultado isError=true, no en un error de protocolo:
// así el agente ve el fallo y puede reaccionar.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     func(ctx context.Context, args json.RawMessage) (string, error)
}

// --- Servidor ---------------------------------------------------------------

type Server struct {
	name    string
	version string

	mu    sync.RWMutex
	tools map[string]Tool
	order []string // preserva el orden de registro en tools/list
}

func NewServer(name, version string) *Server {
	return &Server{name: name, version: version, tools: map[string]Tool{}}
}

// Register añade una herramienta al catálogo. Se registra tal cual; un nombre
// repetido sobrescribe (útil para componer catálogos).
func (s *Server) Register(t Tool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tools[t.Name]; !exists {
		s.order = append(s.order, t.Name)
	}
	s.tools[t.Name] = t
}

// handle despacha una petición y devuelve la respuesta, o nil si era una
// notificación (sin id => no se contesta, según JSON-RPC).
func (s *Server) handle(ctx context.Context, req rpcRequest) *rpcResponse {
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	reply := func(result any, rerr *rpcError) *rpcResponse {
		if isNotification {
			return nil // a una notificación no se responde
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr}
	}

	switch {
	case req.Method == "initialize":
		return reply(s.initializeResult(req.Params), nil)

	case req.Method == "ping":
		return reply(map[string]any{}, nil)

	case strings.HasPrefix(req.Method, "notifications/"):
		// notifications/initialized y similares: no requieren respuesta.
		return nil

	case req.Method == "tools/list":
		return reply(s.listTools(), nil)

	case req.Method == "tools/call":
		result, rerr := s.callTool(ctx, req.Params)
		return reply(result, rerr)

	default:
		return reply(nil, &rpcError{Code: codeMethodNotFound, Message: "método no soportado: " + req.Method})
	}
}

func (s *Server) initializeResult(params json.RawMessage) map[string]any {
	// Devolvemos la versión de protocolo que pida el cliente si la entendemos;
	// si no, la nuestra.
	ver := protocolVersion
	if len(params) > 0 {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
			ver = p.ProtocolVersion
		}
	}
	return map[string]any{
		"protocolVersion": ver,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": s.name, "version": s.version},
	}
}

func (s *Server) listTools() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tools := make([]map[string]any, 0, len(s.order))
	for _, name := range s.order {
		t := s.tools[name]
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		tools = append(tools, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": schema,
		})
	}
	return map[string]any{"tools": tools}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "params inválidos: " + err.Error()}
	}
	s.mu.RLock()
	t, ok := s.tools[p.Name]
	s.mu.RUnlock()
	if !ok {
		return nil, &rpcError{Code: codeInvalidParams, Message: "herramienta desconocida: " + p.Name}
	}
	ctx, endSpan := telemetry.StartToolSpan(ctx, p.Name)
	text, err := t.Handler(ctx, p.Arguments)
	endSpan(err)
	if err != nil {
		// Error de herramienta => resultado isError, no error de protocolo.
		return toolText("error: "+err.Error(), true), nil
	}
	return toolText(text, false), nil
}

func toolText(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

// --- Transporte stdio -------------------------------------------------------

// ServeStdio atiende JSON-RPC por r/w (stdin/stdout), un mensaje por línea,
// hasta EOF o cancelación del contexto.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReaderSize(r, 1<<20)
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := strings.TrimSpace(string(line))
			if trimmed != "" {
				s.serveOne(ctx, []byte(trimmed), enc, bw)
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (s *Server) serveOne(ctx context.Context, raw []byte, enc *json.Encoder, bw *bufio.Writer) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: codeParseError, Message: err.Error()}})
		_ = bw.Flush()
		return
	}
	resp := s.handle(ctx, req)
	if resp != nil {
		_ = enc.Encode(resp) // Encode añade '\n': cumple el framing por líneas
		_ = bw.Flush()
	}
}

// --- Transporte HTTP (JSON-POST simple) -------------------------------------

// HTTPHandler atiende una petición JSON-RPC por POST y responde application/json.
// Si bearer no está vacío, exige "Authorization: Bearer <bearer>".
func (s *Server) HTTPHandler(bearer string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if bearer != "" && r.Header.Get("Authorization") != "Bearer "+bearer {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
			writeJSON(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: codeParseError, Message: err.Error()}})
			return
		}
		resp := s.handle(r.Context(), req)
		if resp == nil {
			w.WriteHeader(http.StatusAccepted) // notificación
			return
		}
		writeJSON(w, *resp)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ServeHTTP arranca el servidor HTTP en addr y bloquea hasta que el contexto
// se cancela o el servidor falla.
func (s *Server) ServeHTTP(ctx context.Context, addr, bearer, path string) error {
	if path == "" {
		path = "/mcp"
	}
	mux := http.NewServeMux()
	mux.Handle(path, s.HTTPHandler(bearer))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[mcp] servidor MCP HTTP escuchando en %s%s", addr, path)
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return fmt.Errorf("mcp http: %w", err)
	}
}
