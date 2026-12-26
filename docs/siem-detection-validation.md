# Módulo SIEM Detection Validation (purple team)

El valor diferencial para un estudio de infraestructura: no solo atacar, sino **medir si el SOC lo detecta**. Este módulo cierra el bucle *ataque → detección esperada → verificación → mejora de reglas* y produce una **matriz de cobertura de detección** por técnica MITRE ATT&CK.

## Flujo

```
1. ARTEX ejecuta una acción ofensiva (vía Claude Code en modo MCP)
        │  siemval_tag_action(technique, asset, t0..t1, correlation_id)
        ▼
2. Se registra la acción con su ventana temporal y técnica ATT&CK
        │  (espera configurable: lag de ingesta del SIEM, p. ej. 60–180 s)
        ▼
3. siemval_check_detection consulta Splunk y/o Wazuh en esa ventana
        ▼
4. Clasifica: detected | alerted | partial | not_detected  → tabla detection_results
        ▼
5. siemval_coverage_report → matriz ATT&CK × ¿detectada? + tasa global
```

## Clasificación

| Estado | Significado |
|---|---|
| `alerted` | El SIEM generó un **notable/alerta** correlacionada (lo mejor) |
| `detected` | Hay eventos/logs del ataque, pero sin alerta (falta regla) |
| `partial` | Detección parcial (algún indicador, no el ataque completo) |
| `not_detected` | Nada en la ventana → **punto ciego** |

La diferencia `detected` vs `alerted` es la más útil para el SOC: "lo estás registrando pero no te salta la alerta → falta una regla de correlación".

## Esquema de base de datos

```sql
-- db/migrations/00NN_detection_results.sql
CREATE TABLE detection_results (
  id             BIGSERIAL PRIMARY KEY,
  task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  finding_id     BIGINT REFERENCES findings(id) ON DELETE SET NULL,
  correlation_id TEXT   NOT NULL,
  technique      TEXT   NOT NULL,              -- MITRE ATT&CK, p. ej. T1190
  asset          TEXT   NOT NULL,
  window_start   TIMESTAMPTZ NOT NULL,
  window_end     TIMESTAMPTZ NOT NULL,
  siem           TEXT   NOT NULL,              -- splunk | wazuh
  status         TEXT   NOT NULL,              -- alerted|detected|partial|not_detected
  evidence       JSONB,                        -- query usada, nº de hits, ids de alerta
  checked_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ON detection_results (task_id);
CREATE INDEX ON detection_results (technique);
```

## Tools MCP

Tres tools nuevas en el catálogo (fase 6):

### `siemval_tag_action`
Marca una acción ofensiva para validarla después.
```json
{
  "technique": "T1190",
  "asset": "api.interno.caixa",
  "window_start": "2026-12-26T18:00:00Z",
  "window_end":   "2026-12-26T18:05:00Z",
  "description": "Explotación de IDOR en /api/v2/users"
}
```
Devuelve un `correlation_id` que se propaga a la telemetría OTel y a los eventos SIEM (así la alerta del SOC y la verificación comparten id).

### `siemval_check_detection`
Consulta el SIEM para una acción etiquetada (o todas las pendientes de un task) y guarda el `detection_result`.
```json
{ "correlation_id": "9c1e...", "siem": "both", "wait_seconds": 120 }
```
- **Splunk**: Search REST API sobre la ventana y host (ver [splunk.md](splunk.md) §4).
- **Wazuh**: consulta al Indexer OpenSearch (ver [wazuh.md](wazuh.md) §5).

### `siemval_coverage_report`
Genera la matriz de cobertura del engagement.
```json
{ "task_id": 42, "format": "matrix" }
```
Salida (resumen):

| Técnica | Táctica | Acciones | Detectadas | Alertadas | Cobertura |
|---|---|---|---|---|---|
| T1046 Network Service Scanning | Discovery | 3 | 3 | 1 | 33% alertado |
| T1190 Exploit Public-Facing App | Initial Access | 2 | 2 | 2 | 100% |
| T1110 Brute Force | Credential Access | 4 | 1 | 0 | **punto ciego** |

Más la **tasa global** (p. ej. "detección 71%, alertado 48%") y la lista de puntos ciegos priorizada por severidad del finding asociado.

## Integración con el resto

- **ATT&CK** (fase 0/7): el campo `technique` en acciones/findings es el eje de todo el módulo.
- **OTel** (fase 2): el `correlation_id` viaja en los spans, así se cruza telemetría de ARTEX con la del SIEM.
- **Reporte** (`report/`): la matriz se incrusta en el informe del engagement, que es justo lo que el SOC quiere de un ejercicio purple team.

## Por qué esto diferencia a ARTEX

La mayoría de herramientas de pentest responden "¿es vulnerable?". Muy pocas responden, en el mismo flujo y de forma automatizada, "¿y mi SOC se habría enterado?". Para un estudio de infraestructura en banca, esa segunda pregunta vale tanto como la primera: convierte cada auditoría en una mejora medible de las reglas de detección.

## Criterios de aceptación

- Cada acción etiquetada produce un `detection_result` con estado y evidencia de la consulta.
- La matriz de cobertura por técnica y la tasa global son correctas contra un caso de prueba conocido (un ataque que el SIEM sí detecta y otro que no).
- El informe del engagement incluye la sección de cobertura de detección.
