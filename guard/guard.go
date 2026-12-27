// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"log"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/promptguard"
	"github.com/Autumn-27/norma/hook"
)

// AuditEntry is the tamper-evident audit record; it lives in package audit so the
// db layer can persist it without an import cycle. Kept as an alias here so the
// rest of the guard (and the API handler) are unchanged.
type AuditEntry = audit.Entry

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	seq         int64                  // contador monótono de entradas de auditoría
	lastHash    string                 // hash de la última entrada (cabeza de la cadena)
	store       audit.Store            // optional durable sink; nil = in-memory only
	scope       string                 // chain identity in the store (e.g. "task:42")
	injections  []InjectionRecord      // flagged prompt-injection attempts in tool output
}

// InjectionRecord is one flagged prompt-injection attempt found in a tool result
// (target-controlled content trying to hijack the agent). Recorded for the
// operator and mirrored into the tamper-evident audit chain.
type InjectionRecord struct {
	Seq     int64  `json:"seq"`
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Rule    string `json:"rule"`
	Score   int    `json:"score"`
	Snippet string `json:"snippet"`
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("Work cancelled; platform security controls blocked execution"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("Manual approval not granted (user denied or approval timed out)"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control \u00b7 non-target defense] This call was intercepted by the platform. " +
		"Reason: " + reason + ". This operation is forbidden."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	// Every tool result is target-influenced content fed back to the LLM, so scan
	// all of them for prompt-injection — not just Bash. A hit is logged, counted
	// and written into the audit chain; the harness does not let a PostToolUse
	// hook rewrite the output, so this is detection + audit, paired with the
	// prompt hardening and the content neutralization in the tools themselves.
	if rep := promptguard.Scan(string(ev.Result)); rep.Suspicious() {
		g.recordInjection(ev.ToolName, rep)
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// recordInjection flags a prompt-injection attempt in a tool result: it writes an
// entry into the tamper-evident audit chain and keeps a capped list for the API.
func (g *Guard) recordInjection(tool string, rep promptguard.Report) {
	var snippet string
	if len(rep.Signals) > 0 {
		snippet = rep.Signals[0].Snippet
	}
	g.record(tool, "injection", "possible prompt-injection in tool output: "+rep.Top(), "")
	g.mu.Lock()
	g.injections = append(g.injections, InjectionRecord{Seq: g.seq, TS: time.Now().Unix(), Tool: tool, Rule: rep.Top(), Score: rep.Score, Snippet: snippet})
	if len(g.injections) > 500 {
		g.injections = g.injections[len(g.injections)-500:]
	}
	g.mu.Unlock()
	log.Printf("[guard] prompt-injection flagged in %s output (rule=%s score=%d)", tool, rep.Top(), rep.Score)
}

// Injections returns a snapshot of flagged prompt-injection attempts (most recent
// last).
func (g *Guard) Injections() []InjectionRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]InjectionRecord, len(g.injections))
	copy(out, g.injections)
	return out
}

// InjectionCount returns how many prompt-injection attempts have been flagged.
func (g *Guard) InjectionCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.injections)
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seq++
	e := AuditEntry{Seq: g.seq, TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd, PrevHash: g.lastHash}
	e.Hash = audit.Hash(e)
	g.lastHash = e.Hash
	g.audit = append(g.audit, e)
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
	if g.store != nil {
		// Persist within the lock so the on-disk seq order matches the chain, and
		// before the tool runs so the attempt is durable. A store error must never
		// block execution — log and carry on; the in-memory chain still stands.
		if err := g.store.AppendAudit(g.scope, e); err != nil {
			log.Printf("[guard] failed to persist audit entry %s#%d: %v", g.scope, e.Seq, err)
		}
	}
}

// VerifyAudit recomputa la cadena sobre las entradas retenidas y reporta la
// primera rotura (manipulación de una fila, borrado, inserción o reordenación).
// Devuelve nil si la ventana retenida está intacta. La primera entrada retenida
// solo se verifica por su propio hash: su PrevHash puede referirse a una entrada
// ya descartada por el recorte del buffer.
func (g *Guard) VerifyAudit() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return audit.VerifyChain(g.audit)
}

// AuditChainHead devuelve el número de secuencia y el hash de la última entrada
// (la cabeza de la cadena), para anclar o exportar la verificación.
func (g *Guard) AuditChainHead() (seq int64, hash string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seq, g.lastHash
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

// SetStore attaches a durable audit sink under scope and continues the persisted
// chain: the next entry's seq and PrevHash follow the last row already stored, so
// a restart does not fork or restart the chain. Best-effort — a load error starts
// a fresh in-memory chain rather than blocking. Call once, before first use.
func (g *Guard) SetStore(store audit.Store, scope string) {
	if store == nil || scope == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.store, g.scope = store, scope
	if seq, lastHash, err := store.AuditTail(scope); err != nil {
		log.Printf("[guard] failed to load audit tail for %s: %v", scope, err)
	} else {
		g.seq, g.lastHash = seq, lastHash
	}
}

// AuditScope returns the chain identity in the store, or "" when audit is
// in-memory only.
func (g *Guard) AuditScope() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.scope
}
