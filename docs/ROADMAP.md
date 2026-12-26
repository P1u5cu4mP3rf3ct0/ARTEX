# ARTEX — Plan de implementación por fases

Objetivo: convertir ARTEX en una herramienta de auditoría/pentest operada desde Claude Pro (sin API key) e integrada con el SIEM del SOC, **abordando un reto por fase** para no desestabilizar lo que ya funciona.

Principios:

- **Una fase, un reto, una rama.** Cada fase entra por PR con sus tests.
- **Feature flags.** Todo lo nuevo nace detrás de un flag (`ARTEX_MCP=1`, `ARTEX_OTEL=1`, `ARTEX_SIEMVAL=1`) para no tocar el camino actual.
- **El modo autónomo clásico sigue funcionando** en todo momento.
- **Criterios de aceptación medibles** por fase.

Leyenda de esfuerzo: S (días), M (1–2 semanas), L (3+ semanas).

---

## Fase 0 — Base y decisiones · S

**Objetivo.** Dejar listas las convenciones antes de escribir código.

**Entregables.**
- Decidir SDK MCP de servidor en Go (reusar el que ya usa `mcphttp/` en sentido cliente, o `mark3labs/mcp-go`).
- Convenciones de atributos (namespace `artex.*`) y mapeo severidad→nivel SIEM (tabla en el README).
- Adoptar **MITRE ATT&CK** como taxonomía transversal (la necesitan las fases 5 y 6).
- Flags de entorno y esqueleto de `docs/`.

**Criterios de aceptación.** Documento de convenciones aprobado; flags definidos; `make build` sigue verde.

---

## Fase 1 — Modo servidor MCP (Claude Pro sin API) · L

**Objetivo.** Que Claude Code, con tu suscripción, mueva ARTEX vía MCP.

**Entregables.**
- Subcomando `artex serve-mcp` con transporte **stdio** y **HTTP** (bearer).
- **Catálogo de tools MCP** que reexpone la lógica de `agent/tools*.go` + `db/` sin pasar por el bucle `agent/` (planner/worker). Reusar `db/`, `traffic/`, `report/`, `guard/` tal cual.
- Desacoplar el **proxy de grabación** (`traffic/`) para que funcione sin el bucle de agentes, manteniendo el binding finding↔tráfico (`db/finding_traffic.go`).
- `.mcp.json` de ejemplo y sección en el README (hecha).
- El panel web pasa a modo observación (ya lee de `db/`, no requiere el agente activo).

**Archivos a tocar / crear.**
- Nuevo `mcpserver/` (server.go, catalog.go, transport_stdio.go, transport_http.go) — inspirado en el `mcpserver/` de ARTEX-CC.
- `cmd/artex/main.go` (registrar el subcomando).
- `server/` (exponer el estado como solo-lectura cuando no hay agente).

**Criterios de aceptación.**
- `claude auth status` = logueado (Pro), **sin** `ANTHROPIC_API_KEY` en el entorno.
- Un engagement completo (recon → finding con evidencia → report) ejecutado 100% desde Claude Code vía MCP.
- `graph_overview` reanuda un engagement parado.

**Riesgos.** Que una tool asuma estado del agente en memoria; mitigación: que todas lean/escriban en `db/`.

---

## Fase 2 — OpenTelemetry · M

**Objetivo.** Columna vertebral de observabilidad, neutra de proveedor.

**Entregables.**
- SDK OTel en el arranque (`cmd/artex/main.go`): provider de trazas, métricas y logs vía **OTLP** (gRPC/HTTP), con `OTEL_EXPORTER_OTLP_ENDPOINT`.
- Instrumentar el ciclo `engagement→task→intent→tool_call` como spans (en `mcpserver/` y, si se usa, en `agent/`).
- Métricas: `artex.findings.count{severity}`, `artex.toolcall.duration`, `artex.coverage.ratio`.
- Config de **OTel Collector** de ejemplo con exportadores a Splunk y Wazuh.

**Archivos.** Nuevo `telemetry/` (otel.go, attrs.go); puntos de instrumentación en `mcpserver/` y `guard/` (el audit hook es ideal para emitir spans de tool call).

**Criterios de aceptación.** Un engagement genera trazas visibles en el Collector; métricas de findings por severidad correctas; apagado con `ARTEX_OTEL=0` sin coste.

---

## Fase 3 — Splunk (HEC) · S

**Objetivo.** Findings y telemetría en Splunk, con el mínimo código.

**Entregables.**
- Canal `splunk-hec` en `notify/` (o plantilla webhook documentada) que postea cada `notify.Snapshot` al HEC (`/services/collector`, `Authorization: Splunk <token>`), `sourcetype=artex:finding`.
- Exportador del Collector a Splunk (trazas/métricas) — fase 2.
- Mapeo a **Splunk CIM** y *correlation searches* de ejemplo.

**Archivos.** `notify/splunk.go` (análogo a `notify/webhook.go`), front en `web/src/app/(main)/system/notify/`.

**Criterios de aceptación.** Un finding `high` aparece en Splunk < 30 s con todos los campos; una *correlation search* genera notable.

---

## Fase 4 — Wazuh · M

**Objetivo.** Eventos de ARTEX como alertas Wazuh.

**Entregables.**
- Emisión de eventos JSON (canal `wazuh` o fichero que tail-ea el agente Wazuh en modo `json`).
- **Decoders + reglas** Wazuh que mapean campos ARTEX → alerta, `level` por severidad, `rule.id` reservado, `mitre.id` poblado.
- Consulta al Wazuh Indexer (OpenSearch) para la fase 6.

**Archivos.** `notify/wazuh.go`; artefactos en `docs/integrations/wazuh/` (decoders.xml, rules.xml, ossec.conf de agente).

**Criterios de aceptación.** Un finding dispara una alerta en el dashboard de Wazuh con el nivel esperado y la técnica ATT&CK.

---

## Fase 5 — Alertado al SOC · S

**Objetivo.** Enrutado y contexto para que el SOC actúe.

**Entregables.**
- Tabla severidad→nivel→acción (README) implementada como política de enrutado.
- Enriquecer cada alerta con asset, técnica ATT&CK y enlace al finding (`public_base_url`).
- **Aviso de inicio/fin de engagement** al SOC (que una auditoría autorizada no se confunda con un ataque real).

**Criterios de aceptación.** El SOC recibe critical/high como notables inmediatos con contexto; low solo en dashboard.

---

## Fase 6 — SIEM Detection Validation · L

**Objetivo.** Medir si el SIEM detecta lo que ARTEX ejecuta (purple team).

**Entregables.**
- Tabla `detection_results` y migración.
- Tools MCP `siemval_tag_action`, `siemval_check_detection`, `siemval_coverage_report`.
- Conectores de consulta a Splunk (search API) y Wazuh (Indexer/API).
- Informe **matriz de cobertura ATT&CK × detección** en el panel y en el reporte.

**Depende de.** Fases 1 (MCP), 2 (OTel/correlación temporal), 3–5 (SIEM poblado) y taxonomía ATT&CK (fase 0).

**Criterios de aceptación.** Tras un engagement, el informe muestra, por técnica, si el SIEM la detectó, con tasa global y lista de "puntos ciegos".

Diseño completo: [siem-detection-validation.md](siem-detection-validation.md).

---

## Fase 7 — Endurecimiento (mejoras propias) · M, intercalable

Lo que llevaría ARTEX a "grado banca". Se puede ir metiendo en paralelo:

1. **Audit log a prueba de manipulación.** Encadenar por hash cada entrada de `guard.AuditEntry` (hash chain / Merkle), export firmado. ARTEX-CC tiene un `audit/` con esquema JSON versionado que sirve de referencia.
2. **Egress governor por scope.** Extender `guard/` a un firewall de red por tarea: los comandos del agente solo salen a proxy/DNS/scope. Clave en una red corporativa.
3. **Mapeo ATT&CK de primera clase.** Campo `technique` en findings e intents (lo reaprovecha la fase 6).
4. **Deduplicación de findings por fingerprint** + flujo de retest (ya tienes `db/finding_retests.go`).
5. **Harness de evals reproducible.** Escenarios tipo DVWA/Juice-Shop/HTB para detectar regresiones entre versiones; `docker-compose.bench.yml` es el punto de partida.
6. **RBAC / multiusuario** (operador, auditor, lector) y segregación por proyecto — necesario para auditoría interna.
7. **Modo air-gapped**: fallback a Ollama local para labs sin salida a internet.
8. **Exportación de reporte** a Markdown/PDF/SARIF para el circuito de gestión de vulnerabilidades del banco.

**Criterios de aceptación (por mejora).** Cada una con su test y su flag; ninguna rompe el modo MCP ni el clásico.

---

## Orden recomendado

`0 → 1 → 2 → 3 → 4 → 5 → 6`, con piezas de la `7` intercaladas (el audit log firmado y el egress conviene tenerlos antes de apuntar a infraestructura real). La fase 1 es la que te desbloquea el "Claude Pro sin API"; la 2 es la que hace posible todo el resto de observabilidad.
