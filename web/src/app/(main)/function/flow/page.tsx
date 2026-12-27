"use client";

import * as React from "react";

import Link from "next/link";

import { WaypointsIcon } from "lucide-react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { Edge, Task, TaskNode } from "@/lib/types";

// Top-level workflow (attack-chain) graph: the agent's exploration flow for a
// task — origin → intents → goals → findings — reusing the per-task canvas but
// promoted to its own page with a task picker so it is actually discoverable.
export default function WorkflowFlowPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState<string>("");
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [loadingTasks, setLoadingTasks] = React.useState(true);
  const sigRef = React.useRef("");

  // Load the task list once, default to the active task (else the most recent).
  React.useEffect(() => {
    api
      .tasks()
      .then(({ tasks, active }) => {
        setTasks(tasks);
        setTaskId((cur) => cur || active || tasks[0]?.id || "");
      })
      .catch(() => {
        // No tasks endpoint data is fine; render the empty state.
      })
      .finally(() => setLoadingTasks(false));
  }, []);

  // Poll the selected task's graph, skipping no-op re-renders (same as the tab).
  React.useEffect(() => {
    if (!taskId) {
      setNodes([]);
      setEdges([]);
      return;
    }
    let cancelled = false;
    sigRef.current = "";
    const load = () => {
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig === sigRef.current) return;
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const timer = setInterval(load, 20000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  const taskLabel = (t: Task) => t.name?.trim() || t.description.trim() || t.goal.trim() || t.id;

  return (
    <div className="flex h-full flex-col gap-4 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <SidebarTrigger />
        <WaypointsIcon className="size-5" />
        <h1 className="font-semibold text-lg">Workflow</h1>
        <span className="text-muted-foreground text-sm">Agent attack-chain flow</span>
        <div className="ml-auto">
          {tasks.length > 0 && (
            <Select value={taskId} onValueChange={setTaskId}>
              <SelectTrigger className="w-[320px]">
                <SelectValue placeholder="Select a task" />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={t.id}>
                    {taskLabel(t)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </div>
      </div>

      {!loadingTasks && tasks.length === 0 ? (
        <Card className="flex-1">
          <CardContent className="flex h-full min-h-[60vh] flex-col items-center justify-center gap-3 text-center">
            <WaypointsIcon className="size-10 text-muted-foreground" />
            <p className="text-muted-foreground text-sm">
              No tasks yet. The workflow graph shows how the agent explores a target — origin, intents, goals and
              findings — so start a task to see its flow here.
            </p>
            <Button asChild variant="outline">
              <Link href="/function/tasks">Go to Tasks</Link>
            </Button>
          </CardContent>
        </Card>
      ) : (
        <Card className="flex-1">
          <CardContent className="p-0">
            <ExplorationGraph
              nodes={nodes}
              edges={edges}
              className="h-[78vh]"
              emptyHint="This task has no graph nodes yet — it builds as the agent runs."
            />
          </CardContent>
        </Card>
      )}
    </div>
  );
}
