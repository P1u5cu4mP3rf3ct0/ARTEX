# OpenTelemetry — columna vertebral de observabilidad

En lugar de un conector por SIEM, ARTEX emite **OTLP** y un **OpenTelemetry Collector** lo reparte. Añadir un destino nuevo = añadir un exportador en el Collector, sin tocar ARTEX.

```
ARTEX ──OTLP──▶ OTel Collector ──┬─▶ Splunk (HEC / Observability)
                                 ├─▶ Wazuh Indexer (OpenSearch)
                                 └─▶ Grafana/Tempo/Prometheus (opcional)
```

## Qué emite ARTEX

### Trazas
Jerarquía de spans: `engagement → task → intent → tool_call`. Un `tool_call` es el punto natural de instrumentación porque ya pasa por el hook de `guard/`.

Atributos (convención `artex.*`):

| Atributo | Ejemplo |
|---|---|
| `artex.engagement.id` | `eng-2026-securitytest` |
| `artex.task.id` / `artex.intent.id` | `42` / `137` |
| `artex.tool.name` | `report_finding` |
| `artex.asset.id` / `artex.asset.name` | `10` / `api.interno.caixa` |
| `artex.finding.severity` | `high` |
| `artex.attack.technique` | `T1190` (MITRE ATT&CK) |
| `artex.correlation_id` | UUID para la validación de detección |

### Métricas
- `artex.findings.count{severity}` — contador.
- `artex.toolcall.duration` — histograma (ms).
- `artex.coverage.ratio` — gauge.
- `artex.detection.rate{technique}` — gauge (fase 6).

### Logs
Reaprovecha `notify.Snapshot` (finding_created / finding_status_changed) como logs OTLP estructurados.

## Instrumentación en el código

Nuevo paquete `telemetry/`:

```go
// telemetry/otel.go
func Init(ctx context.Context) (shutdown func(context.Context) error, err error) {
    // OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_SERVICE_NAME=artex
    // TracerProvider + MeterProvider + LoggerProvider (OTLP gRPC/HTTP)
}
```

Puntos de enganche:
- `cmd/artex/main.go`: `telemetry.Init` al arrancar; `shutdown` al salir.
- `mcpserver/`: un span por tool call.
- `guard/`: el `AuditEntry` ya captura cada tool call → emitir span + log ahí es lo más limpio.

Todo detrás de `ARTEX_OTEL=1`; apagado, coste cero.

## OTel Collector de ejemplo

```yaml
# otel-collector.yaml
receivers:
  otlp:
    protocols:
      grpc: { endpoint: 0.0.0.0:4317 }
      http: { endpoint: 0.0.0.0:4318 }

processors:
  batch: {}
  resource:
    attributes:
      - { key: deployment.environment, value: pentest-lab, action: upsert }

exporters:
  # Splunk HEC (trazas, métricas, logs)
  splunk_hec:
    token: ${SPLUNK_HEC_TOKEN}
    endpoint: https://splunk.interno:8088/services/collector
    source: artex
    sourcetype: artex:otel
    index: security
  # Wazuh Indexer (OpenSearch)
  opensearch:
    http:
      endpoint: https://wazuh-indexer:9200
      tls: { insecure_skip_verify: false }
    logs_index: artex-events

service:
  pipelines:
    traces:  { receivers: [otlp], processors: [batch, resource], exporters: [splunk_hec] }
    metrics: { receivers: [otlp], processors: [batch, resource], exporters: [splunk_hec] }
    logs:    { receivers: [otlp], processors: [batch, resource], exporters: [splunk_hec, opensearch] }
```

## Variables de entorno

| Variable | Significado |
|---|---|
| `ARTEX_OTEL` | `1` activa la telemetría |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | p. ej. `http://otel-collector:4318` |
| `OTEL_SERVICE_NAME` | `artex` |
| `OTEL_RESOURCE_ATTRIBUTES` | `deployment.environment=pentest-lab` |

## Criterios de aceptación

- Un engagement genera la jerarquía de spans completa en el Collector.
- `artex.findings.count{severity="high"}` coincide con los findings reales.
- Con `ARTEX_OTEL=0` no hay overhead ni dependencias activas.
