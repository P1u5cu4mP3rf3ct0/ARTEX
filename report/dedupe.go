package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Deduplicación de findings (Fase 7). Un engagement largo tiende a registrar el
// mismo hallazgo varias veces (reintentos, varios workers, re-tests). fingerprint
// calcula una huella estable y dedupeViews colapsa SOLO los duplicados exactos,
// conservando el primero y el orden. Es conservador a propósito: dos hallazgos
// con distinto nombre/resumen (p. ej. el mismo tipo en endpoints distintos) NO se
// consideran el mismo.

// fingerprint devuelve el SHA-256 (hex) de la huella normalizada de un finding:
// clase + nombre + severidad + resumen. vulnclass y severidad se normalizan en
// minúsculas (son categóricos); nombre y resumen solo se recortan, para no fundir
// hallazgos realmente distintos.
func fingerprint(f findingView) string {
	norm := func(s string) string { return strings.TrimSpace(s) }
	parts := []string{
		strings.ToLower(norm(f.VulnClass)),
		norm(f.Name),
		strings.ToLower(norm(f.Severity)),
		norm(f.Summary),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// dedupeViews elimina duplicados exactos (misma huella), conservando la primera
// aparición y el orden original.
func dedupeViews(fs []findingView) []findingView {
	seen := make(map[string]struct{}, len(fs))
	out := make([]findingView, 0, len(fs))
	for _, f := range fs {
		fp := fingerprint(f)
		if _, dup := seen[fp]; dup {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, f)
	}
	return out
}
