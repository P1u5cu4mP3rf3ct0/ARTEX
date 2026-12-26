# Integración de la Fase 1 (modo servidor MCP) en tu repo

Esta carpeta contiene el **incremento de la Fase 1** más la documentación del proyecto.
No he podido hacer `git` ni `go build` en tu equipo, así que aquí tienes los archivos
listos y los pasos exactos para integrarlos, compilar y subirlos.

## Qué hay aquí

```
README.md                         # README nuevo (reemplaza el actual si te convence)
INTEGRACION.md                    # este archivo
docs/ROADMAP.md                   # plan por fases
docs/mcp-server.md                # diseño/montaje del modo MCP
docs/integrations/opentelemetry.md
docs/integrations/splunk.md
docs/integrations/wazuh.md
docs/siem-detection-validation.md
mcpserver/mcp.go                  # NUEVO: protocolo MCP (JSON-RPC, stdio+HTTP), solo stdlib
mcpserver/catalog.go              # NUEVO: Run() + catálogo de tools
mcpserver/tools.go                # NUEVO: handlers cableados a db/
cmd/artex/main.go                 # MODIFICADO: dispatch del subcomando serve-mcp
```

## Pasos

1. **Clona tu repo** (si no lo tienes ya en local) en una carpeta de trabajo:
   ```powershell
   git clone https://github.com/P1u5cu4mP3rf3ct0/ARTEX.git
   cd ARTEX
   git checkout -b feat/mcp-server
   ```

2. **Copia los archivos** de esta carpeta a la raíz del repo, respetando rutas:
   - `mcpserver\` → nuevo paquete.
   - `cmd\artex\main.go` → reemplaza el tuyo (solo añade el dispatch y la función `runServeMCP`; si prefieres, mira el diff al final y aplícalo a mano).
   - `README.md` y `docs\` → documentación.

3. **Compila** (los módulos resuelven normal en tu equipo):
   ```powershell
   go build ./...
   ```
   Si `go vet ./mcpserver/...` o el build se queja de algo, es casi seguro una
   firma de `db` que haya que ajustar: el protocolo MCP (`mcp.go`) es autónomo y
   no depende de tu código, así que cualquier ajuste será en `tools.go`.

4. **Inicia sesión en Claude Code con tu suscripción** (sin API key):
   ```powershell
   claude auth login
   claude auth status
   ```
   Asegúrate de **no** tener `ANTHROPIC_API_KEY` en el entorno.

5. **Declara el servidor MCP** en `.mcp.json` del repo o en `~/.claude.json`:
   ```json
   {
     "mcpServers": {
       "artex": {
         "command": "artex",
         "args": ["serve-mcp", "--stdio", "--pg", "postgres://usuario:pass@localhost:5433/artex?sslmode=disable"]
       }
     }
   }
   ```
   (o exporta `ARTEX_PG_DSN` y usa `"args": ["serve-mcp","--stdio"]`).

6. **Pruébalo** desde Claude Code:
   ```
   claude
   > Llama a graph_overview y enséñame el estado del engagement.
   ```

7. **Sube los cambios**:
   ```powershell
   git add .
   git commit -m "feat(mcp): modo servidor MCP para usar Claude Code sin API key (Fase 1)"
   git push -u origin feat/mcp-server
   ```

## Qué expone esta Fase 1

Catálogo MCP inicial (todo cableado a tu `db/`, verificado contra tus firmas):

- `graph_overview` — orientación: tareas + estadísticas de findings + recuento de assets.
- `list_assets` — recuento por tipo, o assets de un tipo (paginado).
- `list_findings` — findings recientes.
- `get_finding` — un finding completo por id.
- `report_finding` — registra un finding (valida severidad).
- `set_finding_status` — cambia el estado de triage (valida estado).

## Siguientes incrementos (ya planificados en docs/ROADMAP.md)

- **insert_assets**: cablear a los `Upsert*` de `db/assets.go` (requieren structs Req por tipo).
- **Tráfico**: exponer `traffic_search` / `traffic_get` / `traffic_replay` y desacoplar el proxy del bucle de agentes.
- **Fase 2**: instrumentar con OpenTelemetry (el span de tool call es el punto natural).
- **Fases 3–6**: Splunk, Wazuh, alertado SOC y el módulo SIEM Detection Validation.

## Nota de diseño importante

`norma/mcp` (tu dependencia) es un SDK **cliente** de MCP; no trae servidor. Por eso
`mcpserver/mcp.go` implementa el protocolo con la librería estándar: **cero dependencias
nuevas**. El transporte HTTP es un JSON-POST simple (suficiente para la mayoría de clientes);
el Streamable HTTP completo con SSE/sesiones queda como mejora si lo necesitas para clientes
remotos exigentes.

## Resumen del cambio en cmd/artex/main.go

Solo dos añadidos:
1. Import `"github.com/Autumn-27/artex/mcpserver"`.
2. Al inicio de `run()`, antes de `flag.Parse()`:
   ```go
   if len(os.Args) > 1 && os.Args[1] == "serve-mcp" {
       return runServeMCP(os.Args[2:])
   }
   ```
   y la función `runServeMCP(...)` al final del archivo.
