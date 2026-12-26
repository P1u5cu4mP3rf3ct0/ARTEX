# Modo servidor MCP — montaje y diseño

Cómo ARTEX pasa de "plataforma autónoma con API key" a "servidor MCP que mueve tu Claude Pro".

## 1. La idea

Claude Code (primera parte, con tu suscripción) es el agente. ARTEX deja de llamar al LLM y se limita a **ofrecer herramientas MCP** + guardar estado + capturar evidencias. Resultado: usas Pro/Max **sin API key** y dentro de las condiciones de uso.

```
Claude Code  ──MCP──▶  artex serve-mcp  ──▶  PostgreSQL + proxy de grabación
 (suscripción)            (tus tools)
```

## 2. Transportes

| Transporte | Uso | Arranque |
|---|---|---|
| **stdio** | Claude Code lo lanza como subproceso | `artex serve-mcp --stdio` |
| **HTTP (Streamable)** | Cliente remoto o compartido (Cursor, Cline, Windsurf, Zed) | `artex serve-mcp --http 127.0.0.1:8789` + `Authorization: Bearer <token>` |

Ya tienes el lado cliente de ambos en `mcphttp/` (Streamable HTTP + SSE) y en `server/mcpdiscover.go`; el modo servidor es el espejo de eso.

## 3. Login sin API key

```bash
claude auth login      # "Claude account (Pro/Max)"
claude auth status      # verifica
# IMPORTANTE: no definas ANTHROPIC_API_KEY en el entorno de Claude Code,
# o usará API de pago en vez de la suscripción.
```

> No uses `claude setup-token` para inyectar el token en el bucle autónomo de ARTEX: incumple las condiciones de la suscripción y arriesga el baneo. El modo MCP no lo necesita.

## 4. Configuración en Claude Code

`~/.claude.json` (global) o `.mcp.json` (por proyecto):

```json
{
  "mcpServers": {
    "artex": {
      "command": "artex",
      "args": ["serve-mcp", "--stdio", "--pg", "${ARTEX_PG}", "--proxy", "127.0.0.1:8788"]
    }
  }
}
```

Para HTTP:

```json
{
  "mcpServers": {
    "artex": {
      "type": "http",
      "url": "http://127.0.0.1:8789/mcp",
      "headers": { "Authorization": "Bearer ${ARTEX_MCP_TOKEN}" }
    }
  }
}
```

## 5. Capturar tráfico como evidencia

`--proxy 127.0.0.1:8788` levanta el MITM de grabación (`traffic/`). Apunta las herramientas a él:

```bash
export HTTPS_PROXY=http://127.0.0.1:8788
curl -x http://127.0.0.1:8788 https://objetivo-en-scope/...
```

Cada request/response queda disponible para `traffic_search`/`traffic_get`/`traffic_replay` y para atarlo a un finding con `bind_finding_traffic`. Confía la CA del proxy como hoy.

## 6. Diseño del catálogo de tools

El catálogo reexpone lo que hoy invoca tu planner (`agent/tools.go`, `agent/tools_insert.go`, `agent/toolcatalog.go`) pero como tools MCP independientes del bucle. Cada tool:

- Lee/escribe **solo en `db/`** (nada de estado en memoria del agente), para que Claude Code pueda parar y reanudar.
- Devuelve JSON compacto + un resumen legible.
- Pasa por `guard/` (hook PreToolUse) para auditoría e intercept rules.

Boceto de interfaz (ilustrativo, Go):

```go
// mcpserver/catalog.go
type MCPTool interface {
    Name() string
    Description() string
    InputSchema() json.RawMessage
    Call(ctx context.Context, args json.RawMessage) (Result, error)
}

// Ejemplo: report_finding reutiliza db.InsertFinding + guard
func (t reportFinding) Call(ctx context.Context, raw json.RawMessage) (Result, error) {
    var in struct{ Severity, Name, Summary string; AssetIDs []int64 /* ... */ }
    _ = json.Unmarshal(raw, &in)
    if !db.ValidSeverity(in.Severity) { return Result{}, ErrBadSeverity }
    id, err := t.store.InsertFinding(ctx, /* ... */)   // misma lógica que hoy
    t.otel.FindingCreated(in.Severity)                  // fase 2
    return okResult(id), err
}
```

## 7. El panel web en modo MCP

El panel ya lee de `db/`, así que funciona sin el agente activo: se vuelve el **tablero de observación** del engagement que mueve Claude Code (assets, grafo, findings, tráfico, cobertura, reporte), en vivo vía el `broadcast`/SSE que ya tienes (`server/broadcast.go`).

## 8. Checklist de aceptación

- [ ] `claude auth status` logueado (Pro) y `ANTHROPIC_API_KEY` **ausente**.
- [ ] Engagement completo ejecutado solo desde Claude Code vía MCP.
- [ ] Findings con tráfico de evidencia atado.
- [ ] `graph_overview` reanuda un engagement previo.
- [ ] El modo autónomo clásico sigue arrancando igual.
