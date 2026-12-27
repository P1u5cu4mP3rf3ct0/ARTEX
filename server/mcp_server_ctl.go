package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcpserver"
)

// mcpServerCtl manages the in-process MCP HTTP server that the web UI can start
// and stop. This is the "Server" side of the MCP page: it exposes ARTEX's tool
// catalog over HTTP so an external MCP client (e.g. Claude connected over HTTP,
// or any MCP-capable agent) can drive the engagement — findings, assets,
// traffic — without an API key on the ARTEX side.
//
// It is deliberately separate from the stdio transport that Claude Code spawns
// via `docker compose exec ... serve-mcp --stdio`: that path is launched by the
// client on demand and is not something the web server can (or should) manage.
// The HTTP transport, by contrast, is a long-lived listener, so the web server
// owns its lifecycle and reports live status to the UI.
type mcpServerCtl struct {
	mu        sync.Mutex
	httpSrv   *http.Server
	running   bool
	addr      string
	hasToken  bool
	toolCount int
	startedAt time.Time
}

// mcpSrvState is the process-wide controller. There is one web Server per
// process, so a single instance is correct and keeps the Server struct
// untouched.
var mcpSrvState = &mcpServerCtl{}

// defaultMCPAddr binds on all interfaces inside the container so the mapped
// Docker port (8789) reaches it from the host. In a lab this is fine; set a
// Bearer token from the UI to require auth.
const defaultMCPAddr = "0.0.0.0:8789"

// start brings the HTTP MCP server up. It listens synchronously (net.Listen) so
// a bind failure — e.g. the port is already taken — is returned to the caller
// instead of being swallowed in a goroutine.
func (c *mcpServerCtl) start(dbh *db.DB, addr, token string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return errors.New("MCP server is already running")
	}
	if dbh == nil {
		return errors.New("database unavailable")
	}
	if addr == "" {
		addr = defaultMCPAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	srv := mcpserver.NewServer("artex", BuildVersion)
	cat := mcpserver.BuildCatalog(dbh, nil)
	for _, t := range cat {
		srv.Register(t)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", srv.HTTPHandler(token))
	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()

	c.httpSrv = httpSrv
	c.running = true
	c.addr = addr
	c.hasToken = token != ""
	c.toolCount = len(cat)
	c.startedAt = time.Now()
	return nil
}

// stop shuts the HTTP MCP server down, with a bounded grace period so a stuck
// connection can't hang the request.
func (c *mcpServerCtl) stop() {
	c.mu.Lock()
	srv := c.httpSrv
	c.httpSrv = nil
	c.running = false
	c.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

// status is a JSON-friendly snapshot for the UI.
func (c *mcpServerCtl) status() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := map[string]any{
		"running":    c.running,
		"addr":       c.addr,
		"path":       "/mcp",
		"tool_count": c.toolCount,
		"has_token":  c.hasToken,
		"started_at": int64(0),
	}
	if c.running {
		m["started_at"] = c.startedAt.Unix()
	}
	return m
}

func mcpWriteJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// GET /api/mcp/server — current status of the HTTP MCP server.
func (s *Server) mcpServerStatus(w http.ResponseWriter, r *http.Request) {
	mcpWriteJSON(w, mcpSrvState.status())
}

// POST /api/mcp/server/start — start the HTTP MCP server. Body: {addr?, token?}.
func (s *Server) mcpServerStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Addr  string `json:"addr"`
		Token string `json:"token"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body)
	if s.m == nil || s.m.pg == nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := mcpSrvState.start(s.m.pg, body.Addr, body.Token); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	mcpWriteJSON(w, mcpSrvState.status())
}

// POST /api/mcp/server/stop — stop the HTTP MCP server.
func (s *Server) mcpServerStop(w http.ResponseWriter, r *http.Request) {
	mcpSrvState.stop()
	mcpWriteJSON(w, mcpSrvState.status())
}
