package redact

import (
	"strings"
	"testing"
)

func TestScrubMasksSecrets(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		leaked string // subcadena sensible que NO debe quedar
	}{
		{"password kv", "login con password=hunter2secret", "hunter2secret"},
		{"api_key colon", "api_key: 9f8e7d6c5b4a3210zzzz", "9f8e7d6c5b4a3210zzzz"},
		{"bearer", "Authorization: Bearer abcdef0123456789tok", "abcdef0123456789tok"},
		{"aws key", "cred AKIAIOSFODNN7EXAMPLE en el bucket", "AKIAIOSFODNN7EXAMPLE"},
		{"client secret", "client_secret=supersecretvalue99", "supersecretvalue99"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := Scrub(c.in)
			if strings.Contains(out, c.leaked) {
				t.Errorf("el secreto no fue enmascarado: %q -> %q", c.in, out)
			}
			if !strings.Contains(out, "[REDACTED") {
				t.Errorf("no se insertó la marca de redacción: %q", out)
			}
		})
	}
}

func TestScrubKeepsKeyName(t *testing.T) {
	out := Scrub("password=hunter2")
	if !strings.Contains(out, "password=") {
		t.Errorf("debería conservar el nombre del campo: %q", out)
	}
}

func TestScrubPrivateKey(t *testing.T) {
	in := "clave:\n-----BEGIN RSA PRIVATE KEY-----\nMIIExxxxSECRETxxxx\n-----END RSA PRIVATE KEY-----\nfin"
	out := Scrub(in)
	if strings.Contains(out, "MIIExxxxSECRETxxxx") {
		t.Errorf("el cuerpo de la clave privada no fue enmascarado: %q", out)
	}
}

func TestScrubLeavesCleanText(t *testing.T) {
	in := "IDOR en /api/v2/users: se puede acceder a otros usuarios cambiando el id"
	if out := Scrub(in); out != in {
		t.Errorf("no debería tocar texto sin secretos: %q -> %q", in, out)
	}
}
