# Integración con Splunk

Dos caminos, complementarios:

1. **Findings en vivo vía HEC** — el más rápido, reutiliza el canal webhook que ya tienes.
2. **Trazas y métricas vía OTel Collector** — exportador `splunk_hec` (ver [opentelemetry.md](opentelemetry.md)).

## 1. HTTP Event Collector (HEC)

### Alta del token en Splunk
Settings → Data Inputs → HTTP Event Collector → New Token. Guarda el token y habilita HEC. Índice sugerido: `security`.

### Canal `splunk-hec` en ARTEX
Es un caso particular del webhook genérico (`notify/webhook.go`): mismo mecanismo (URL + headers + plantilla), con cabecera `Authorization: Splunk <token>` y el envoltorio `event` del HEC.

- **Endpoint**: `https://splunk.interno:8088/services/collector`
- **Header**: `Authorization: Splunk ${SPLUNK_HEC_TOKEN}`
- **Plantilla** (a partir de `notify.Snapshot`):

```json
{
  "time": {{.UnixTime}},
  "host": "artex",
  "source": "artex",
  "sourcetype": "artex:finding",
  "index": "security",
  "event": {
    "finding_id": {{.FindingID}},
    "task_id": {{.TaskID}},
    "severity": {{json .Severity}},
    "vuln_class": {{json .VulnClass}},
    "name": {{json .Name}},
    "summary": {{json .Summary}},
    "assets": {{json .Assets}},
    "status": {{json .ToStatus}},
    "attack_technique": {{json .Technique}},
    "detail_url": {{json .DetailURL}},
    "correlation_id": {{json .CorrelationID}}
  }
}
```

> Implementación: `notify/splunk.go` análogo a `notify/webhook.go`, enmascarando `url` y `token` como ya hace `SecretKeys()`.

## 2. Mapeo a Splunk CIM

Para que encaje con Enterprise Security, mapea a los datamodels **Alerts** / **Vulnerabilities**:

| Campo ARTEX | Campo CIM |
|---|---|
| `severity` | `severity` (critical/high/medium/low) |
| `name` | `signature` |
| `vuln_class` | `category` |
| `assets[]` | `dest` / `dvc` |
| `attack_technique` | `annotations.mitre_attack` |
| `correlation_id` | `correlation_id` |

`props.conf` / `transforms.conf` de ejemplo para extraer campos del JSON si no usas CIM nativo:

```ini
# props.conf
[artex:finding]
KV_MODE = json
TIME_PREFIX = "time":
SHOULD_LINEMERGE = false
```

## 3. Correlation searches (notables para el SOC)

```spl
index=security sourcetype=artex:finding severity IN ("critical","high")
| eval urgency=if(severity="critical","critical","high")
| table _time finding_id name severity assets attack_technique detail_url
```

Guárdala como *correlation search* en ES para generar **notables** y disparar el alertado del SOC (fase 5). Para el módulo de validación de detección (fase 6), estas mismas búsquedas se reutilizan filtrando por `correlation_id`.

## 4. Consulta de vuelta (para SIEM Detection Validation)

El módulo purple team (fase 6) consulta Splunk vía la **Search REST API**:

```
POST https://splunk.interno:8089/services/search/jobs
search=search index=* host=<asset> earliest=<t0> latest=<t1> | stats count
```

Se usa para comprobar si Splunk registró/alertó el ataque en la ventana temporal etiquetada. Detalle en [siem-detection-validation.md](siem-detection-validation.md).

## Criterios de aceptación

- Un finding `high` aparece en `index=security sourcetype=artex:finding` en < 30 s.
- Una *correlation search* genera un notable con el contexto (asset, técnica, enlace).
