"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, FileTextIcon, GitCompareArrowsIcon, PrinterIcon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { DeltaReport, Task } from "@/lib/types";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("Copied Markdown");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("Copy failed; please select the text manually");
    }
  }

  async function openPrintable() {
    try {
      const htmlDoc = await api.reportHtml(taskId);
      const blob = new Blob([htmlDoc], { type: "text/html" });
      const url = URL.createObjectURL(blob);
      const win = window.open(url, "_blank");
      if (!win) {
        toast.error("Allow pop-ups to open the report");
      }
      // Revoke after the tab has had time to load the document.
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (e) {
      toast.error(`Could not open report: ${String(e)}`);
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        Loading...…
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        No report available
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> Penetration test report (Markdown)
          </CardTitle>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={openPrintable}>
              <PrinterIcon /> Print-ready report
            </Button>
            {report && (
              <Button size="sm" variant="outline" onClick={copy}>
                {copied ? <CheckIcon /> : <CopyIcon />} Copy
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>{content}</CardContent>
      </Card>
      <RetestCard taskId={taskId} />
    </div>
  );
}

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

// RetestCard compares this task's findings against a chosen baseline task:
// fixed / still present / new.
function RetestCard({ taskId }: { taskId: string }) {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [baseline, setBaseline] = React.useState("");
  const [delta, setDelta] = React.useState<DeltaReport | null>(null);
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    api
      .tasks()
      .then(({ tasks }) => setTasks(tasks.filter((t) => t.id !== taskId)))
      .catch(() => {
        // Baseline selection is optional.
      });
  }, [taskId]);

  const run = async (base: string) => {
    setBaseline(base);
    if (!base) {
      setDelta(null);
      return;
    }
    setLoading(true);
    try {
      setDelta(await api.reportDelta(taskId, base));
    } catch (e) {
      toast.error(`Retest compare failed: ${String(e)}`);
    } finally {
      setLoading(false);
    }
  };

  const label = (t: Task) => t.name?.trim() || t.description?.trim() || t.id;
  const bucket = (title: string, items: DeltaReport["new"], tone: string) => (
    <div>
      <div className={`mb-1 text-xs font-semibold ${tone}`}>
        {title} ({items.length})
      </div>
      {items.length === 0 ? (
        <p className="text-xs text-muted-foreground">None</p>
      ) : (
        <ul className="space-y-1">
          {[...items]
            .sort((a, b) => (SEV_RANK[a.severity] ?? 4) - (SEV_RANK[b.severity] ?? 4))
            .map((it) => (
              <li key={`${title}-${it.key}`} className="text-xs">
                <span className="uppercase text-muted-foreground">[{it.severity || "info"}]</span> {it.name}
                {it.cvss_score > 0 && <span className="text-muted-foreground"> · CVSS {it.cvss_score.toFixed(1)}</span>}
              </li>
            ))}
        </ul>
      )}
    </div>
  );

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <GitCompareArrowsIcon className="size-4" /> Retest comparison
        </CardTitle>
        <Select value={baseline} onValueChange={run}>
          <SelectTrigger className="w-[280px]">
            <SelectValue placeholder="Compare against a baseline task…" />
          </SelectTrigger>
          <SelectContent>
            {tasks.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {label(t)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </CardHeader>
      <CardContent>
        {!baseline ? (
          <p className="text-sm text-muted-foreground">
            Pick an earlier run as the baseline to see what is fixed, still present, or new.
          </p>
        ) : loading ? (
          <p className="text-sm text-muted-foreground">Comparing…</p>
        ) : delta ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {bucket("Fixed", delta.fixed, "text-emerald-600 dark:text-emerald-400")}
            {bucket("Still present", delta.persisting, "text-amber-600 dark:text-amber-400")}
            {bucket("New", delta.new, "text-red-600 dark:text-red-400")}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
