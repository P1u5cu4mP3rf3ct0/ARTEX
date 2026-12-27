package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// oneCommandProvider asks for a single Bash command, then ends the turn.
type oneCommandProvider struct {
	command string
	calls   int
}

func (p *oneCommandProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if p.calls == 1 {
		input, _ := json.Marshal(map[string]string{"command": p.command})
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "cmd", ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: string(input)}, {Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *oneCommandProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// The planner and the main agent both have Bash, so the task Guard must cover them
// exactly as it covers workers: command rules, human approval and the audit log.
func TestGuardCoversPlannerAndMainAgent(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	for _, tc := range []struct {
		name, lane, rule string // rule: "" | deny | ask
		approve, final   bool
		wantRun          bool
	}{
		{name: "planner without a rule", lane: "planner", wantRun: true},
		{name: "planner denied", lane: "planner", rule: "deny"},
		{name: "planner approved", lane: "planner", rule: "ask", approve: true, wantRun: true},
		{name: "final planner round denies an unanswered approval", lane: "planner", rule: "ask", final: true},
		{name: "main agent without a rule", lane: "mainagent", wantRun: true},
		{name: "main agent denied", lane: "mainagent", rule: "deny"},
		{name: "main agent approved", lane: "mainagent", rule: "ask", approve: true, wantRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := s.m.CreateTask("guard wiring", "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := strconv.ParseInt(task.ID, 10, 64)
			t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })

			marker := filepath.Join(t.TempDir(), fmt.Sprintf("ran-%d", time.Now().UnixNano()))
			if tc.rule != "" {
				rule, err := s.m.pg.CreateInterceptRule("guard wiring", "tool_input", "string", marker, tc.rule, "", 1, true, false, 0, "deny")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_, _ = s.m.pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
					s.m.interceptor.Invalidate()
				})
			}
			s.m.interceptor.Invalidate()

			s.cfgMu.Lock()
			s.llmProv, s.llmOn = &oneCommandProvider{command: "touch " + marker}, true
			s.cfgMu.Unlock()
			bundle := s.agentsForTask(task)

			cards := 0
			emit := func(a db.Activity) {
				if a.Kind != "intercept_request" {
					return
				}
				cards++
				if a.Worker != tc.lane {
					t.Errorf("approval card in lane %q, want %q", a.Worker, tc.lane)
				}
				var card struct {
					ID int64 `json:"pending_id"`
				}
				_ = json.Unmarshal([]byte(a.Detail), &card)
				if tc.approve {
					if err := s.m.interceptor.Decide(card.ID, true); err != nil {
						t.Error(err)
					}
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if tc.final {
				ctx = agent.WithTaskClock(ctx, agent.TaskClock{DeadlineUnix: time.Now().Unix() - 5, Final: true})
			}
			if tc.lane == "planner" {
				_, _, err = bundle.pl.Plan(ctx, id, s.m.assets, task.Store, "goal", nil, emit)
			} else {
				_, err = bundle.main.Chat(ctx, id, 0, s.m.assets, task.Store, "goal", "go", emit, nil, nil, nil, nil)
			}
			if ctx.Err() != nil {
				t.Fatal("the run was held until the test timeout")
			}
			if err != nil {
				t.Fatal(err)
			}

			_, statErr := os.Stat(marker)
			if ran := statErr == nil; ran != tc.wantRun {
				t.Fatalf("command ran=%v, want %v", ran, tc.wantRun)
			}
			if (tc.rule == "ask") != (cards == 1) {
				t.Fatalf("approval cards=%d", cards)
			}
			audited, blocked := false, false
			for _, e := range task.Guard.Audit() {
				audited = audited || (e.Tool == "Bash" && e.Command == "touch "+marker)
				blocked = blocked || (e.Tool == "Bash" && e.Action == "block")
			}
			if !audited {
				t.Fatal("the attempt was not written to the audit log")
			}
			if tc.wantRun && blocked {
				t.Fatal("command ran but the audit marked it blocked")
			}
			// A refused command must be audited as blocked. The final round is the
			// exception: its run budget and the approval deadline expire together, so
			// the run may abandon the call before the deny is recorded — there the
			// contract is only "did not run and did not hang", checked above.
			if !tc.wantRun && !tc.final && !blocked {
				t.Fatal("refused command was not marked blocked in the audit")
			}
			if rows, err := s.m.pg.ListTaskIntercepts(task.ID); err != nil || (tc.rule != "") != (len(rows) == 1) {
				t.Fatalf("approval records=%d err=%v", len(rows), err)
			}
		})
	}
}
