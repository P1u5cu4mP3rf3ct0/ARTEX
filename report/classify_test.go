package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestClassificationLine(t *testing.T) {
	if classificationLine(0, "", "", nil) != "" {
		t.Fatal("empty classification must render nothing")
	}
	got := classificationLine(9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-89", []string{"T1190"})
	for _, want := range []string{"9.8", "CVSS:3.1", "CWE-89", "T1190"} {
		if !strings.Contains(got, want) {
			t.Fatalf("classification line missing %q: %s", want, got)
		}
	}
}

func TestSARIFCarriesCVSSandCWE(t *testing.T) {
	cls := db.ClassifyFinding("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-89", []string{"T1190"})
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "sqli", "name": "SQLi", "severity": "high", "summary": "s",
		"cvss_vector": cls.CVSSVector, "cvss_score": cls.CVSSScore, "cwe": cls.CWE, "attack": cls.ATTACK,
	})
	out, err := ToSARIF(Input{Title: "t", GeneratedAt: time.Now(), Findings: []*db.Node{{Kind: db.KindFinding, Payload: payload}}})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	s := string(out)
	// security-severity must be the CVSS score, and the CWE/ATT&CK tags present.
	for _, want := range []string{`"security-severity": "9.8"`, `"cwe": "CWE-89"`, "external/cwe/cwe-89", "attack/T1190"} {
		if !strings.Contains(s, want) {
			t.Fatalf("SARIF missing %q:\n%s", want, s)
		}
	}
}
