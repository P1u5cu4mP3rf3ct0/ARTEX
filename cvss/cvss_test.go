package cvss

import "testing"

func TestParseKnownVectors(t *testing.T) {
	cases := []struct {
		vec  string
		base float64
		sev  string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3, "medium"},
		{"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"},
	}
	for _, c := range cases {
		got, ok := Parse(c.vec)
		if !ok {
			t.Errorf("%s: not parsed", c.vec)
			continue
		}
		if got.Base != c.base || got.Severity != c.sev {
			t.Errorf("%s: got %.1f/%s, want %.1f/%s", c.vec, got.Base, got.Severity, c.base, c.sev)
		}
	}
}

func TestParseRejectsJunk(t *testing.T) {
	for _, v := range []string{"", "nonsense", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, ok := Parse(v); ok {
			t.Errorf("accepted invalid vector %q", v)
		}
	}
}
