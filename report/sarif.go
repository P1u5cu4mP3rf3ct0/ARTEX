package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// SARIF 2.1.0: formato estándar de resultados de análisis de seguridad. Exportar
// los findings a SARIF permite llevarlos al circuito de gestión de
// vulnerabilidades del banco: GitHub code scanning, DefectDojo, SonarQube y otros
// lo ingieren directamente. (Fase 7: interoperabilidad.)
//
// Se reutiliza el mismo Input que Markdown(), así que quien ya genera el informe
// puede emitir SARIF con los mismos datos.

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
const sarifToolURI = "https://github.com/P1u5cu4mP3rf3ct0/ARTEX"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    sarifText      `json:"message"`
	Properties map[string]any `json:"properties,omitempty"`
}

// sarifLevel mapea la severidad de ARTEX al nivel SARIF.
func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low":
		return "note"
	default:
		return "none"
	}
}

// securitySeverity es la puntuación 0-10 (estilo CVSS) que GitHub code scanning
// usa para clasificar; va en properties como cadena.
func securitySeverity(severity string) string {
	switch severity {
	case "critical":
		return "9.5"
	case "high":
		return "8.0"
	case "medium":
		return "5.5"
	case "low":
		return "3.0"
	default:
		return "0.0"
	}
}

// ToSARIF parsea los findings del Input (igual que Markdown) y devuelve un
// documento SARIF 2.1.0 indentado.
func ToSARIF(in Input) ([]byte, error) {
	fs := make([]findingView, 0, len(in.Findings))
	for _, n := range in.Findings {
		fs = append(fs, parseFinding(n))
	}
	fs = dedupeViews(fs)
	return buildSARIF(nz(in.Title, "ARTEX"), fs)
}

// buildSARIF es la transformación pura (sin BD): findings -> SARIF. Un rule por
// clase de vulnerabilidad distinta, un result por finding.
func buildSARIF(toolName string, fs []findingView) ([]byte, error) {
	rulesByID := map[string]sarifRule{}
	var ruleOrder []string
	results := make([]sarifResult, 0, len(fs))

	for _, f := range fs {
		ruleID := nz(f.VulnClass, "uncategorized")
		// security-severity drives severity in GitHub code scanning: prefer the real
		// CVSS base score, falling back to a number derived from the label.
		secSev := securitySeverity(f.Severity)
		if f.CVSSScore > 0 {
			secSev = fmt.Sprintf("%.1f", f.CVSSScore)
		}
		if _, ok := rulesByID[ruleID]; !ok {
			rulesByID[ruleID] = sarifRule{
				ID:               ruleID,
				Name:             ruleID,
				ShortDescription: sarifText{Text: nz(f.VulnClass, "Uncategorized finding")},
				Properties:       map[string]any{"security-severity": secSev, "tags": sarifTags(f)},
			}
			ruleOrder = append(ruleOrder, ruleID)
		}
		props := map[string]any{
			"severity":          nz(f.Severity, "info"),
			"security-severity": secSev,
		}
		if f.CVSSVector != "" {
			props["cvss_vector"] = f.CVSSVector
		}
		if f.CWE != "" {
			props["cwe"] = f.CWE
		}
		if len(f.ATTACK) > 0 {
			props["attack"] = f.ATTACK
		}
		results = append(results, sarifResult{
			RuleID:     ruleID,
			Level:      sarifLevel(f.Severity),
			Message:    sarifText{Text: nz(f.Summary, nz(f.Name, ruleID))},
			Properties: props,
		})
	}

	sort.Strings(ruleOrder)
	rules := make([]sarifRule, 0, len(ruleOrder))
	for _, id := range ruleOrder {
		rules = append(rules, rulesByID[id])
	}

	doc := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           toolName,
				InformationURI: sarifToolURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// sarifTags surfaces the CWE and ATT&CK ids as conventional rule tags, the form
// GitHub code scanning and other SARIF consumers index on.
func sarifTags(f findingView) []string {
	var tags []string
	if f.CWE != "" {
		tags = append(tags, "external/cwe/"+strings.ToLower(f.CWE))
	}
	for _, t := range f.ATTACK {
		tags = append(tags, "attack/"+t)
	}
	return tags
}
