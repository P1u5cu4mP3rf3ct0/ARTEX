package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
	RecordDetection(context.Context, db.FindingDetection) (int64, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**Traffic evidence for a finding (optional)**: when reporting with report_finding, if you have HTTP requests/responses you have reviewed and confirmed support the finding, use traffic_refs to bind the real IDs in reproduction order; domain and time are only for candidate filtering, not attribution. For non-HTTP findings (TCP, etc.), uncaptured, or no exact match, omit or pass []; keep command output, logs and other verifiable evidence in evidence, and note the unbound reason. Do not guess IDs or re-probe just to capture packets."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
