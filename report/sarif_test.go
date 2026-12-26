package report

import (
	"encoding/json"
	"testing"
)

func TestBuildSARIFStructure(t *testing.T) {
	fs := []findingView{
		{VulnClass: "idor", Name: "Broken access control", Severity: "high", Summary: "IDOR en /api/v2/users"},
		{VulnClass: "sqli", Name: "SQL injection", Severity: "critical", Summary: "SQLi en login"},
		{VulnClass: "idor", Name: "Otro IDOR", Severity: "medium", Summary: "IDOR en /orders"},
	}
	raw, err := buildSARIF("ARTEX", fs)
	if err != nil {
		t.Fatalf("buildSARIF devolvió error: %v", err)
	}

	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("salida no es JSON válido: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, esperaba 2.1.0", doc.Version)
	}
	if len(doc.Runs) != 1 {
		t.Fatalf("esperaba 1 run, hay %d", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "ARTEX" {
		t.Errorf("driver.name = %q", run.Tool.Driver.Name)
	}
	// 3 findings => 3 results.
	if len(run.Results) != 3 {
		t.Errorf("esperaba 3 results, hay %d", len(run.Results))
	}
	// idor + sqli => 2 rules distintas (idor aparece 2 veces pero se deduplica).
	if len(run.Tool.Driver.Rules) != 2 {
		t.Errorf("esperaba 2 rules, hay %d", len(run.Tool.Driver.Rules))
	}
}

func TestSARIFLevelMapping(t *testing.T) {
	cases := map[string]string{
		"critical": "error",
		"high":     "error",
		"medium":   "warning",
		"low":      "note",
		"":         "none",
	}
	for sev, want := range cases {
		if got := sarifLevel(sev); got != want {
			t.Errorf("sarifLevel(%q) = %q, esperaba %q", sev, got, want)
		}
	}
}

func TestToSARIFEmpty(t *testing.T) {
	raw, err := ToSARIF(Input{Title: "vacío"})
	if err != nil {
		t.Fatalf("ToSARIF vacío devolvió error: %v", err)
	}
	var doc sarifLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("salida no es JSON válido: %v", err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 {
		t.Errorf("un informe vacío debe tener 1 run y 0 results")
	}
}
