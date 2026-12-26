# Integración con Wazuh

Wazuh ingiere eventos de ARTEX y los convierte en alertas con reglas propias. Dos vías:

1. **Eventos JSON que un agente Wazuh recoge** (recomendado, robusto).
2. **Vía OTel Collector → Wazuh Indexer (OpenSearch)** para trazas/métricas ([opentelemetry.md](opentelemetry.md)).

## 1. Emisión de eventos

ARTEX escribe cada finding como una línea JSON en un fichero que el agente Wazuh lee en modo `json`. (Alternativa: canal `wazuh` que envía por syslog al manager.)

Fichero `/var/ossec/logs/artex/findings.json` (una línea por evento):

```json
{"source":"artex","finding_id":812,"severity":"high","vuln_class":"idor","name":"Broken access control en /api/v2/users","assets":["api.interno.caixa"],"attack_technique":"T1190","correlation_id":"9c1e...","detail_url":"https://artex.interno/findings/812"}
```

### Config del agente Wazuh
`/var/ossec/etc/ossec.conf`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/artex/findings.json</location>
</localfile>
```

## 2. Decoders

Con `log_format=json`, Wazuh decodifica los campos automáticamente como `data.<campo>`. No hace falta decoder a medida; basta con reglas que miren `data.source == "artex"`.

## 3. Reglas

`/var/ossec/etc/rules/artex_rules.xml` — `level` derivado de la severidad, `rule.id` en un rango reservado (p. ej. 100700–100799), técnica ATT&CK en `<mitre>`:

```xml
<group name="artex,pentest,">

  <rule id="100700" level="0">
    <decoded_as>json</decoded_as>
    <field name="source">artex</field>
    <description>Evento ARTEX</description>
  </rule>

  <rule id="100701" level="14">
    <if_sid>100700</if_sid>
    <field name="severity">critical</field>
    <description>ARTEX: finding CRÍTICO - $(name) en $(assets)</description>
    <mitre><id>$(attack_technique)</id></mitre>
  </rule>

  <rule id="100702" level="11">
    <if_sid>100700</if_sid>
    <field name="severity">high</field>
    <description>ARTEX: finding ALTO - $(name) en $(assets)</description>
    <mitre><id>$(attack_technique)</id></mitre>
  </rule>

  <rule id="100703" level="7">
    <if_sid>100700</if_sid>
    <field name="severity">medium</field>
    <description>ARTEX: finding MEDIO - $(name)</description>
  </rule>

  <rule id="100704" level="4">
    <if_sid>100700</if_sid>
    <field name="severity">low</field>
    <description>ARTEX: finding BAJO - $(name)</description>
  </rule>

</group>
```

Tras instalar: `systemctl restart wazuh-manager`. Pruébalo con `/var/ossec/bin/wazuh-logtest` pegando una línea JSON de ejemplo.

## 4. Mapeo de severidad → nivel Wazuh

| Severidad ARTEX | Wazuh level | Notable SOC |
|---|---|---|
| `critical` | 14 | Sí, inmediato |
| `high` | 11 | Sí |
| `medium` | 7 | Agregado |
| `low` | 4 | Dashboard |

## 5. Consulta de vuelta (SIEM Detection Validation)

El módulo purple team (fase 6) consulta el **Wazuh Indexer** (OpenSearch) por alertas en la ventana temporal etiquetada:

```
POST https://wazuh-indexer:9200/wazuh-alerts-*/_search
{ "query": { "bool": { "filter": [
  { "term":  { "agent.name": "<asset>" } },
  { "range": { "timestamp": { "gte": "<t0>", "lte": "<t1>" } } }
] } } }
```

Si hay alertas que correspondan a la técnica/host de un ataque etiquetado → `detected`/`alerted`; si no → `not_detected`. Detalle en [siem-detection-validation.md](siem-detection-validation.md).

## Criterios de aceptación

- Un finding `critical` genera una alerta Wazuh level 14 con la técnica ATT&CK.
- `wazuh-logtest` valida las reglas con eventos de ejemplo.
- El Indexer es consultable por host y ventana temporal.
