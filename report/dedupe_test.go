package report

import "testing"

func TestFingerprintStableAndDistinct(t *testing.T) {
	a := findingView{VulnClass: "idor", Name: "Broken access", Severity: "high", Summary: "en /users"}
	// Igual salvo espacios/mayúsculas en campos categóricos => misma huella.
	b := findingView{VulnClass: "IDOR", Name: "Broken access", Severity: "High", Summary: "en /users"}
	if fingerprint(a) != fingerprint(b) {
		t.Error("la huella debería ignorar mayúsculas/espacios en vulnclass y severity")
	}
	// Distinto resumen => huella distinta (conservador: no funde hallazgos distintos).
	c := findingView{VulnClass: "idor", Name: "Broken access", Severity: "high", Summary: "en /orders"}
	if fingerprint(a) == fingerprint(c) {
		t.Error("resúmenes distintos deberían dar huellas distintas")
	}
}

func TestDedupeViewsRemovesExactDuplicates(t *testing.T) {
	fs := []findingView{
		{VulnClass: "idor", Name: "A", Severity: "high", Summary: "s1"},
		{VulnClass: "sqli", Name: "B", Severity: "critical", Summary: "s2"},
		{VulnClass: "idor", Name: "A", Severity: "high", Summary: "s1"}, // duplicado exacto de la 1ª
		{VulnClass: "idor", Name: "A", Severity: "high", Summary: "s3"}, // mismo tipo/nombre, resumen distinto => se conserva
	}
	out := dedupeViews(fs)
	if len(out) != 3 {
		t.Fatalf("esperaba 3 tras dedupe, hay %d", len(out))
	}
	// Orden preservado y primera aparición conservada.
	if out[0].Name != "A" || out[1].Name != "B" || out[2].Summary != "s3" {
		t.Errorf("orden/selección inesperados: %+v", out)
	}
}

func TestDedupeViewsEmpty(t *testing.T) {
	if got := dedupeViews(nil); len(got) != 0 {
		t.Errorf("dedupe de nil debería dar vacío, dio %d", len(got))
	}
}
