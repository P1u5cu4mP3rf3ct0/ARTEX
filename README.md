# ARTEX

**Plataforma autónoma de auditoría y pentest asistida por IA, operada desde tu suscripción de Claude (sin API key) y validada contra tu SIEM.**

Backend en Go + frontend Next.js. Fork/variante de [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0), con un nuevo modo **servidor MCP** para usar Claude Pro/Max a través de Claude Code, integración con **Wazuh** y **Splunk** vía **OpenTelemetry**, alertado al **SOC**, y un módulo de **SIEM Detection Validation** (purple team) que comprueba si tu SIEM detecta lo que ARTEX ejecuta.

> **Solo uso autorizado.** ARTEX es una herramienta de seguridad ofensiva para pentest, red/purple team, CTFs y laboratorios. Úsala únicamente contra sistemas propios o con permiso explícito por escrito. En un banco, eso implica alcance firmado, ventana de pruebas acordada y aviso previo al SOC.

---

## Tabla de contenidos

- [Dos formas de usar ARTEX](#dos-formas-de-usar-artex)
- [Modo MCP: usar tu Claude Pro sin API key](#modo-mcp-usar-tu-claude-pro-sin-api-key)
  - [Por qué este es el camino correcto](#por-qué-este-es-el-camino-correcto)
  - [Arquitectura del modo MCP](#arquitectura-del-modo-mcp)
  - [Montaje paso a paso](#montaje-paso-a-paso)
  - [Qué herramientas MCP expone ARTEX](#qué-herramientas-mcp-expone-artex)
- [Observabilidad y SIEM](#observabilidad-y-siem)
  - [OpenTelemetry como columna vertebral](#opentelemetry-como-columna-vertebral)
  - [Splunk (HEC)](#splunk-hec)
  - [Wazuh](#wazuh)
  - [Alertado al SOC](#alertado-al-soc)
- [Módulo SIEM Detection Validation (purple team)](#módulo-siem-detection-validation-purple-team)
- [Plan de implementación por fases](#plan-de-implementación-por-fases)
- [Instalación](#instalación)
- [Seguridad y cumplimiento](#seguridad-y-cumplimiento)
- [Licencia y atribución](#licencia-y-atribución)

---

## Dos formas de usar ARTEX

ARTEX puede operar de dos maneras, y el objetivo de este proyecto es que la primera sea la principal:

| | **Modo MCP (nuevo, recomendado)** | **Modo autónomo (clásico)** |
|---|---|---|
| Cerebro | **Claude Code** con tu suscripción | Bucle propio de ARTEX (`agent/`) |
| Credencial LLM | Ninguna API key: login de suscripción | `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / Ollama |
| Rol de ARTEX | **Servidor MCP** + estado + evidencias | Plataforma completa |
| Coste | Incluido en tu plan Pro/Max | Consumo de API o modelo local |

Ambos comparten el mismo PostgreSQL, el mismo grafo de assets/exploración, las mismas evidencias de tráfico y el mismo panel web. Puedes alternar según la tarea.

---

## Modo MCP: usar tu Claude Pro sin API key

### Por qué este es el camino correcto

La suscripción **Claude Pro/Max no es una credencial de API genérica**: solo está autorizada a través de clientes de primera parte de Anthropic (claude.ai, las apps y **Claude Code**). Por eso ARTEX **no** mete el token de la suscripción en su bucle interno contra `/v1/messages`.

En su lugar, invertimos la arquitectura: **Claude Code es el agente** (iniciado con `claude auth login`, que es primera parte y está permitido) y **ARTEX es el servidor MCP** que Claude Code invoca. Así usas tu Pro sin API key, dentro de las condiciones de uso, y sin riesgo de que te limiten o bloqueen la cuenta.

> ⚠️ **No uses el truco del token OAuth.** Extraer el token de `claude setup-token` y mandarlo como Bearer a la API desde el bucle autónomo incumple las condiciones de la suscripción y suele acabar en baneo. El modo MCP logra el mismo objetivo de forma sostenible y, además, con mejor control y auditoría.

### Arquitectura del modo MCP

```
┌────────────────────┐     MCP (stdio / HTTP)     ┌───────────────────────────┐
│     Claude Code      │ ───────────────────────────▶│   ARTEX  (serve-mcp)       │
│  (tu suscripción Pro)│                             │                           │
│  = el "cerebro"      │ ◀───────────────────────────│  • catálogo de tools MCP  │
└─────────┬────────────┘   resultados / contexto     │  • grafo assets/explor.   │
          │                                          │  • findings + evidencias  │
          │  comandos de shell (nmap, ffuf, curl…)   │  • proxy de grabación     │
          ▼                                          │  • PostgreSQL              │
┌────────────────────┐    tráfico HTTPS capturado    └─────────────┬─────────────┘
│  Proxy de grabación │◀───────────────────────────────────────────┘
│   (traffic/)        │                                             │ OTLP
└────────────────────┘                                             ▼
                                               ┌───────────────────────────────┐
                                               │  OpenTelemetry Collector        │
                                               └───┬───────────────┬────────────┘
                                                   ▼               ▼
                                              Splunk (HEC)     Wazuh (indexer)
                                                   │               │
                                                   └──────▶  SOC  ◀─┘
```

Claude Code decide qué probar y en qué orden; ARTEX ejecuta, registra assets, planifica intents, guarda findings con su tráfico de evidencia, lleva la cobertura y emite telemetría. El panel web pasa a ser el **tablero de observación en vivo** (lo que escribe Claude Code vía MCP, lo ven los humanos en la web).

### Montaje paso a paso

El montaje completo y los detalles de transporte están en **[docs/mcp-server.md](docs/mcp-server.md)**. Resumen:

**1. Arranca PostgreSQL e inicializa el engagement** (igual que hoy):

```bash
cp config.example.json config.json   # rellena la conexión a la base de datos
./start.sh                            # el backend queda en http://localhost:8787
```

**2. Inicia sesión en Claude Code con tu suscripción** (primera parte, sin API key):

```bash
claude auth login       # elige "Claude account (Pro/Max)"
claude auth status      # confirma el login
```

**3. Arranca ARTEX en modo servidor MCP** (subcomando nuevo, ver [plan fase 1](#plan-de-implementación-por-fases)):

```bash
artex serve-mcp --stdio --pg "postgres://localhost/artex" --proxy 127.0.0.1:8788
```

- `--stdio` expone el servidor por stdin/stdout para que lo lance Claude Code.
- `--proxy` levanta el proxy de grabación; apunta tus herramientas a `http://127.0.0.1:8788` para capturar tráfico y atarlo a los findings.
- Para otros clientes (Cursor, Cline, Windsurf) usa el transporte HTTP: `artex serve-mcp --http 127.0.0.1:8789` con cabecera `Authorization: Bearer <token>`.

**4. Declara el servidor en Claude Code** (`~/.claude.json` o un `.mcp.json` del proyecto):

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

**5. Lanza Claude Code y pídele la auditoría**:

```
claude
> Audita 10.0.0.0/24 de nuestro laboratorio, empezando por reconocimiento. Alcance autorizado: ticket SEC-1234.
```

Claude llamará a `graph_overview` para orientarse, insertará assets, planificará intents, probará superficies, registrará findings con evidencia y actualizará la cobertura. Si paras y vuelves mañana, `graph_overview` lo retoma donde estaba.

### Qué herramientas MCP expone ARTEX

El catálogo MCP reexpone la lógica que hoy usa tu planner interno (`agent/tools*.go`, `db/`). Agrupado:

- **Orientación y objetivos**: `graph_overview`, `set_goals`, `prove_goal`, `update_engagement`.
- **Assets y alcance**: `insert_assets`, `list_assets`, `asset_search`, `scope_check`.
- **Exploración**: `add_intent`, `record_fact`, `record_coverage`.
- **Findings y evidencia**: `report_finding`, `bind_finding_traffic`, `retest_finding`, `generate_report`.
- **Tráfico**: `traffic_hosts`, `traffic_search`, `traffic_get`, `traffic_replay`.
- **Validación de detección (purple team)**: `siemval_tag_action`, `siemval_check_detection`, `siemval_coverage_report` (ver módulo abajo).

---

## Observabilidad y SIEM

### OpenTelemetry como columna vertebral

En lugar de escribir un conector a medida para cada SIEM, ARTEX emite **telemetría OpenTelemetry (OTLP)** y un **OpenTelemetry Collector** la reparte a Splunk, Wazuh y lo que quieras añadir después. Un solo pipeline, neutro de proveedor.

Qué emite ARTEX:

- **Trazas**: `engagement → task → intent → tool_call` como spans anidados, con atributos `artex.task.id`, `artex.intent.id`, `artex.tool.name`, `artex.asset.id`, `artex.attack.technique` (MITRE ATT&CK).
- **Métricas**: findings por severidad, llamadas a herramientas, latencias, cobertura, tasa de detección del SIEM.
- **Logs**: eventos de hallazgo y cambios de estado (reaprovechando `notify.Snapshot`).

Detalles, convenciones semánticas y config del Collector: **[docs/integrations/opentelemetry.md](docs/integrations/opentelemetry.md)**.

### Splunk (HEC)

La vía más rápida, porque reutiliza el **canal webhook genérico** que ya tienes en `notify/webhook.go`: cada finding se envía al **HTTP Event Collector** de Splunk como un evento JSON con `sourcetype=artex:finding`. En paralelo, el Collector OTLP puede exportar trazas y métricas a Splunk. Mapeo de campos a Splunk CIM, plantilla HEC y *correlation searches* para notables del SOC en **[docs/integrations/splunk.md](docs/integrations/splunk.md)**.

### Wazuh

ARTEX emite eventos JSON que un agente Wazuh recoge (o que llegan al Wazuh Indexer vía el Collector). Se incluyen **decoders y reglas** que mapean los campos de ARTEX a alertas Wazuh, con `level` derivado de la severidad del finding, y el `rule.id` reservado para ATT&CK. Config de agente, decoders, reglas y consultas al indexer en **[docs/integrations/wazuh.md](docs/integrations/wazuh.md)**.

### Alertado al SOC

El enrutado por severidad es explícito:

| Severidad ARTEX | Wazuh level | Acción SOC |
|---|---|---|
| `critical` | 13–15 | Notable inmediato + guardia |
| `high` | 10–12 | Notable + cola prioritaria |
| `medium` | 7–9 | Alerta agregada |
| `low` | 3–6 | Solo registro/dashboard |

El SOC recibe estas alertas con el contexto (asset, técnica ATT&CK, enlace al finding en ARTEX) para poder actuar y, sobre todo, para **medir su propia capacidad de detección** con el módulo siguiente.

---

## Módulo SIEM Detection Validation (purple team)

El valor diferencial para un estudio de tu infraestructura: **comprobar si el SIEM detecta los ataques que ARTEX ejecuta.** No basta con atacar; hay que saber qué se te escapa.

Cómo funciona:

1. **Etiquetado**: cada acción ofensiva relevante se marca con un `correlation_id`, su técnica **MITRE ATT&CK**, el asset objetivo y la ventana temporal (`siemval_tag_action`).
2. **Consulta de vuelta**: tras un retardo configurable (para dar margen a la ingesta del SIEM), el módulo pregunta al SIEM si hubo detección en esa ventana para ese host/técnica (`siemval_check_detection`):
   - **Splunk**: ejecuta una búsqueda sobre la ventana y clasifica si hubo evento / notable.
   - **Wazuh**: consulta el Wazuh Indexer (OpenSearch) / API por alertas en la ventana.
3. **Clasificación**: `detected` / `alerted` (saltó notable) / `partial` / `not_detected`, guardado como `detection_result` ligado al finding y a la técnica.
4. **Matriz de cobertura de detección**: informe ATT&CK técnica × ¿detectada?, con tasa global (`siemval_coverage_report`). Este es el entregable que quiere el SOC: dónde hay ceguera y qué regla falta.

Esto cierra el bucle **ataque → detección esperada → verificación → mejora de reglas**. Diseño completo, esquema de BD (`detection_results`) y las tres tools MCP en **[docs/siem-detection-validation.md](docs/siem-detection-validation.md)**.

---

## Plan de implementación por fases

Para avanzar sin liarnos, un reto por fase. El plan detallado (objetivos, archivos a tocar, criterios de aceptación y riesgos de cada fase) está en **[docs/ROADMAP.md](docs/ROADMAP.md)**. Resumen:

| Fase | Reto | Resultado |
|---|---|---|
| **0** | Base y decisiones | Alcance, convenciones, feature flags |
| **1** | **MCP server mode** | Claude Pro sin API key moviendo ARTEX |
| **2** | **OpenTelemetry** | Trazas/métricas/logs por OTLP (la columna) |
| **3** | **Splunk (HEC)** | Findings y telemetría en Splunk |
| **4** | **Wazuh** | Eventos, decoders y reglas en Wazuh |
| **5** | **Alertado SOC** | Enrutado por severidad + ATT&CK |
| **6** | **SIEM Detection Validation** | Matriz de cobertura purple team |
| **7** | **Endurecimiento** (mis mejoras) | Audit log firmado, egress, evals, RBAC |

Las fases 1 y 2 son la base de todo; 3–5 se apoyan en 2; la 6 necesita 1–5 y el mapeo ATT&CK; la 7 se puede ir intercalando.

---

## Instalación

Idéntica al modo clásico (PostgreSQL + binario o Docker). La única diferencia del modo MCP es que, en vez de configurar una API key, inicias sesión en Claude Code y arrancas `artex serve-mcp`. Ver [Montaje paso a paso](#montaje-paso-a-paso) y [docs/mcp-server.md](docs/mcp-server.md).

```bash
git clone https://github.com/P1u5cu4mP3rf3ct0/ARTEX.git
cd ARTEX
./install.sh
```

---

## Seguridad y cumplimiento

Pensado para un entorno regulado (banca):

- **Alcance autorizado obligatorio**: las tools rechazan objetivos fuera del scope del engagement.
- **Egress controlado**: los comandos del agente solo alcanzan proxy/DNS/scope (`guard/` + firewall por tarea).
- **Audit log a prueba de manipulación**: cada tool call encadenada con hash (fase 7).
- **Cifrado de credenciales en reposo** y enmascarado de secretos en logs y notificaciones (`notify/mask.go` ya enmascara).
- **Evidencia trazable**: cada finding atado a su request/response real (`db/finding_traffic.go`).
- **Aviso al SOC**: el propio ARTEX notifica el inicio del engagement, para que una auditoría autorizada no se confunda con un incidente real.

---

## Licencia y atribución

ARTEX se distribuye bajo **AGPL-3.0**. Es un trabajo derivado de [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (Copyright © Autumn-27, BaaRai y los colaboradores de ARTEX), también AGPL-3.0. Si ejecutas una versión modificada como servicio en red, la sección 13 de la AGPL te obliga a ofrecer su código fuente a los usuarios.
