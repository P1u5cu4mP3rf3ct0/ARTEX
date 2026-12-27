package notify

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// splunkChannel envía cada finding al HTTP Event Collector (HEC) de Splunk, para
// que llegue al SIEM/SOC (Fase 3). Es un canal dedicado en vez de usar el webhook
// genérico porque así presetea el sobre HEC, enmascara el token y fija el
// sourcetype, sin que el usuario tenga que escribir una plantilla.
//
// Config:
//
//	url        endpoint HEC, p. ej. https://splunk:8088/services/collector
//	token      token HEC (secreto)
//	index      índice destino (opcional)
//	sourcetype opcional, por defecto "artex:finding"
//	source     opcional, por defecto "artex"
//	host       opcional, por defecto "artex"
//
// HEC espera un objeto JSON por evento (no un array), así que enviamos una
// petición por finding y devolvemos cuántos se entregaron: si una falla a mitad
// de un lote, el resto queda sin marcar como entregado y se reintenta luego.
type splunkChannel struct{}

func (splunkChannel) Kind() string { return KindSplunk }

// HEC aguanta mucho volumen; 0 = sin límite por defecto.
func (splunkChannel) DefaultRatePerMin() int { return 0 }

// El token es la credencial; la URL es el destino (ver DestinationKeys).
func (splunkChannel) SecretKeys() []string { return []string{"token"} }

func (splunkChannel) DestinationKeys() []string { return []string{"url"} }

func (splunkChannel) Validate(cfg map[string]any) error {
	raw := cfgString(cfg, "url")
	if raw == "" {
		return errors.New("Missing HEC URL (url)")
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("Invalid HEC URL: %w", err)
	}
	if cfgString(cfg, "token") == "" {
		return errors.New("Missing HEC token")
	}
	return nil
}

func (c splunkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	url := cfgString(cfg, "url")
	headers := map[string]string{"Authorization": "Splunk " + cfgString(cfg, "token")}

	sourcetype := cfgString(cfg, "sourcetype")
	if sourcetype == "" {
		sourcetype = "artex:finding"
	}
	source := cfgString(cfg, "source")
	if source == "" {
		source = "artex"
	}
	host := cfgString(cfg, "host")
	if host == "" {
		host = "artex"
	}
	index := cfgString(cfg, "index") // opcional

	sent := 0
	for _, it := range m.Items {
		event := map[string]any{
			"finding_id": it.FindingID,
			"name":       it.Title(),
			"vulnclass":  it.VulnClass,
			"severity":   it.Severity,
			"summary":    it.Summary,
			"assets":     it.Assets,
			"detail_url": it.DetailURL,
		}
		if it.IsStatusChange() {
			event["from_status"] = it.FromStatus
			event["to_status"] = it.ToStatus
			event["status_change"] = StatusLabel(it.FromStatus) + " -> " + StatusLabel(it.ToStatus)
		}
		payload := map[string]any{
			"time":       time.Now().Unix(),
			"host":       host,
			"source":     source,
			"sourcetype": sourcetype,
			"event":      event,
		}
		if index != "" {
			payload["index"] = index
		}
		if _, err := doJSON(ctx, http.MethodPost, url, headers, payload); err != nil {
			// Devolvemos lo entregado hasta aquí; el resto se reintenta.
			return sent, err
		}
		sent++
	}
	return sent, nil
}
