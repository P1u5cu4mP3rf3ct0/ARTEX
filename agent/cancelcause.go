package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"The user paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; running intents return to the frontier (open) and are re-claimed and executed from the start after the task resumes")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "The orchestration agent paused the task",
		"The orchestration agent called the pause_task tool to pause this task. This Planner/Worker run was actively cancelled; running intents return to the frontier (open) and run again after resuming")
	AbortTaskDeleted = cause("task_deleted", "The task was deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier cancelled the task's running Planner, Workers and main Agent; this run's results will no longer be used")
	AbortPausedOnReload = cause("paused_on_reload", "The backend restored the task paused state",
		"On startup the backend restored the task's paused state from persisted database state. This run was cancelled; normally there is no running Agent during the restore phase")
	AbortGoalMet = cause("goal_met", "The planner judged the task goal achieved",
		"The planner judged the task goal achieved and set the task to done, then cancelled still-running Workers; these intents are marked stopped, not failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "The grace period for the task timeout wrap-up ran out",
		"After the task reached timeout it waited for running Workers to wrap up gracefully, but the 90-second drain grace period was still not enough, so a hard cancel was performed; intents are marked exhausted, and facts and assets already written during wrap-up are kept")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "The planner terminated this intent",
		"The planner called kill_work to actively terminate this intent, usually meaning the direction went astray or has no further value; the intent is marked stopped and is not auto-re-claimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "The user paused this Worker intent",
		"The user paused the running Worker. This call was cancelled and the intent became paused; recorded intents, facts, findings and activity are all kept, and it re-executes from the start after resuming")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "The user deleted this Worker intent",
		"The user deleted the running Worker. This call was cancelled; after the Worker exits the write region, the server handles the intent per the user's chosen deletion mode \u2014 a soft delete only marks it deleted and keeps all outputs, a hard delete cascades removal of this intent and the downstream nodes supported only by it")
	AbortWorkFinished = cause("work_finished", "The Worker finished normally and released its context",
		"The Worker finished normally and the engine released its context resources in detachWork. This is not a run interruption; if it appears in an interruption message, a cancel and a teardown event raced")
	AbortPausedRaceGuard = cause("paused_race_guard", "New runs refused while the task is paused",
		"While the task is paused, the engine refuses to issue new execution contexts, to prevent a race between claim and pause from still starting a Worker; already-claimed intents return to the frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "The user stopped this conversation turn",
		"The user clicked stop, actively aborting this main Agent or chat Agent run. Activity already produced is kept, and the next message can still be sent")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task pause also aborted the main Agent conversation",
		"When the user paused the task, the running main Agent conversation was cancelled too. Activity already produced is kept; the message is not auto-replayed after the task resumes")
	AbortChatTurnFinished = cause("chat_turn_finished", "This conversation turn finished normally and released its context",
		"This conversation turn finished normally and the server is releasing the turn's context resources. This is not a run interruption; if it appears in an interruption message, a cancel and a teardown event raced")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "The backend process is shutting down",
		"The backend process received SIGINT or SIGTERM and is restarting, updating or shutting down. All running Agents are cancelled; leftover running intents are reset to open and re-executed after restart")
	AbortRunHardTimeout = cause("run_hard_timeout", "The single-run hard-timeout fallback fired",
		"A single run exceeded the soft wall-clock budget plus extra grace, meaning a model request or some tool did not return for a long time, so the normal turn-boundary wrap-up could not run. Focus on the last unreturned tool call before the interruption")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "The upstream context reached its deadline",
			"The upstream context reached its deadline, but the setter did not attach a named cause via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "The canceller attached no named cause",
			"The upstream context was cancelled, but the canceller did not attach a named cause via context.WithCancelCause; register a cause in agent/cancelcause.go and wire it into that cancellation point", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
