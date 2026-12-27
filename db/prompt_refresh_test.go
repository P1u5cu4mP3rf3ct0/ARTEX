package db

import (
	"fmt"
	"testing"
	"time"
)

func TestRefreshPromptIfChinese(t *testing.T) {
	d, err := Open("")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	cases := []struct {
		name, by, text string
		wantChanged    bool
	}{
		{"old built-in", "system", "你是规划者", true},
		{"user edit still in Chinese", "ui", "你是我的规划者", false},
		{"already English", "system", "You are the planner", false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var id int64
			key := fmt.Sprintf("refresh-%d-%d", i, time.Now().UnixNano())
			if err := d.QueryRow(`INSERT INTO agents(key,name) VALUES($1,$1) RETURNING id`, key).Scan(&id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM agents WHERE id=$1`, id) })
			if _, err := d.SavePrompt(id, tc.text, "", tc.by); err != nil {
				t.Fatal(err)
			}
			if err := d.RefreshPromptIfChinese(id, "ENGLISH"); err != nil {
				t.Fatal(err)
			}
			var current string
			var versions, kept int
			if err := d.QueryRow(`SELECT p.template_text,
				(SELECT count(*) FROM agent_prompts WHERE agent_id=$1),
				(SELECT count(*) FROM agent_prompts WHERE agent_id=$1 AND template_text=$2)
				FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, id, tc.text).Scan(&current, &versions, &kept); err != nil {
				t.Fatal(err)
			}
			if kept != 1 {
				t.Fatal("previous prompt text was lost")
			}
			if changed := current == "ENGLISH"; changed != tc.wantChanged || versions != 1+map[bool]int{true: 1}[changed] {
				t.Fatalf("current=%q versions=%d", current, versions)
			}
		})
	}
}
