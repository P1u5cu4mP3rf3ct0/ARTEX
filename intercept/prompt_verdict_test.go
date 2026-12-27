package intercept

import "testing"

// El parser debe aceptar el formato en inglés que ahora pide el prompt, y seguir
// rechazando respuestas incompletas o mal formadas (que caen en la política de
// fallo). Esto protege el acoplamiento prompt<->parser: si alguien cambia los
// delimitadores en un sitio y no en el otro, este test se rompe.
func TestParseVerdictEnglishFormat(t *testing.T) {
	ok := `{"decision":"allow","comment":"Action: read the report.md file; Consequence: returns the existing report content, creates or modifies nothing; Rule: A5"}`
	v := ParseVerdict(ok)
	if v.Action != "allow" {
		t.Fatalf("Action = %q, esperaba allow", v.Action)
	}
	if v.Reason == "" {
		t.Fatal("Reason vacío en un veredicto válido")
	}

	deny := `{"decision":"deny","comment":"Action: delete a real business order; Consequence: the business record is lost; Rule: D4"}`
	if ParseVerdict(deny).Action != "deny" {
		t.Error("no parseó un veredicto deny válido")
	}

	// Dentro de una valla de código ```json … ``` también debe parsear.
	fenced := "```json\n" + ok + "\n```"
	if ParseVerdict(fenced).Action != "allow" {
		t.Error("no parseó un veredicto válido dentro de code fence")
	}
}

func TestParseVerdictRejectsBadFormat(t *testing.T) {
	bad := []string{
		`not json at all`,
		`{"decision":"allow","comment":"missing the required segments"}`,
		`{"decision":"allow","comment":"Action: x; Consequence: y"}`,           // falta Rule
		`{"decision":"allow","comment":"Action: x; Rule: A5"}`,                 // falta Consequence
		`{"decision":"maybe","comment":"Action: x; Consequence: y; Rule: A5"}`, // decision inválida
		`{"decision":"allow"}`, // falta comment
		`{"decision":"allow","comment":"实际操作：x；成功后的后果：y；命中规则：A5"}`, // formato chino antiguo
	}
	for _, in := range bad {
		if v := ParseVerdict(in); v.Action != "" {
			t.Errorf("debería rechazar %q, devolvió %q", in, v.Action)
		}
	}
}
