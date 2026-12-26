// Package redact enmascara secretos en texto libre antes de exportarlo. Un
// informe de pentest (Markdown, SARIF) suele llevar evidencia con credenciales
// capturadas; compartir ese informe no debe filtrar tokens, contraseñas ni
// claves. Scrub es conservador: solo toca patrones claramente sensibles, para no
// borrar evidencia legítima.
package redact

import "regexp"

const mask = "[REDACTED]"

var (
	// Bloque de clave privada PEM (RSA/EC/OPENSSH/…), de BEGIN a END.
	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// Pares clave=valor / clave: valor con nombre sensible. Conserva el nombre y
	// el separador, enmascara el valor (con comilla de apertura opcional).
	reKeyValue = regexp.MustCompile(`(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd)\b(\s*[:=]\s*)("?)([^\s"']+)`)

	// Esquema Bearer en cabeceras Authorization.
	reBearer = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._\-]{8,}`)

	// AWS Access Key ID.
	reAWSKey = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
)

// Scrub devuelve s con los secretos reconocidos enmascarados.
func Scrub(s string) string {
	if s == "" {
		return s
	}
	s = rePrivateKey.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = reKeyValue.ReplaceAllString(s, "${1}${2}${3}"+mask)
	s = reBearer.ReplaceAllString(s, "${1} "+mask)
	s = reAWSKey.ReplaceAllString(s, mask)
	return s
}
