"use client";

import * as React from "react";

import { FileCode2Icon, RadarIcon, SearchCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { FindingDetection } from "@/lib/types";

// Purple-team detection coverage for one finding: whether the blue team saw the
// action behind it. Operators can run the configured SIEM check or log a verdict
// by hand; the autonomous agent records its own via the record_detection tool.
const STATUS_META: Record<FindingDetection["status"], { label: string; variant: "default" | "secondary" | "destructive" | "outline" }> = {
  detected: { label: "Detected", variant: "default" },
  logged: { label: "Logged only", variant: "secondary" },
  not_detected: { label: "Not detected", variant: "destructive" },
  inconclusive: { label: "Inconclusive", variant: "outline" },
};

const MANUAL_STATUSES: FindingDetection["status"][] = ["detected", "logged", "not_detected", "inconclusive"];

function fmtTime(ts?: string | null) {
  return ts ? new Date(ts).toLocaleString("zh-CN") : "—";
}

export function FindingDetectionPanel({
  findingId,
  initial,
  readOnly,
}: {
  findingId: number;
  initial?: FindingDetection[];
  readOnly?: boolean;
}) {
  const [rows, setRows] = React.useState<FindingDetection[]>(initial ?? []);
  const [checking, setChecking] = React.useState(false);
  const [manual, setManual] = React.useState<FindingDetection["status"]>("detected");
  const [saving, setSaving] = React.useState(false);
  const [sigma, setSigma] = React.useState("");
  const [sigmaLoading, setSigmaLoading] = React.useState(false);

  const reload = React.useCallback(async () => {
    try {
      setRows(await api.findingDetections(findingId));
    } catch (e) {
      toast.error(`Could not load detections: ${String(e)}`);
    }
  }, [findingId]);

  const runCheck = async () => {
    setChecking(true);
    try {
      const r = await api.checkFindingDetection(findingId);
      toast.success(`SIEM check: ${r.status}${r.note ? ` — ${r.note}` : ""}`);
      await reload();
    } catch (e) {
      toast.error(`SIEM check failed: ${String(e)}`);
    } finally {
      setChecking(false);
    }
  };

  const record = async () => {
    setSaving(true);
    try {
      await api.recordFindingDetection(findingId, { status: manual, source: "manual" });
      await reload();
    } catch (e) {
      toast.error(`Could not record: ${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const suggestSigma = async () => {
    setSigmaLoading(true);
    try {
      const r = await api.suggestFindingSigma(findingId);
      setSigma(r.sigma);
    } catch (e) {
      toast.error(`Could not generate Sigma: ${String(e)}`);
    } finally {
      setSigmaLoading(false);
    }
  };

  const latest = rows[0];

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <RadarIcon className="size-4" />
          Detection coverage
          {latest && (
            <Badge variant={STATUS_META[latest.status].variant}>{STATUS_META[latest.status].label}</Badge>
          )}
        </CardTitle>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={suggestSigma} disabled={sigmaLoading}>
            <FileCode2Icon className="size-4" />
            {sigmaLoading ? "…" : "Suggest Sigma"}
          </Button>
          {!readOnly && (
            <Button size="sm" variant="outline" onClick={runCheck} disabled={checking}>
              <SearchCheckIcon className="size-4" />
              {checking ? "Checking…" : "Check SIEM"}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Did the blue team see this? Run the configured SIEM check, or log a verdict by hand.
        </p>
        {rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">No detection records yet.</p>
        ) : (
          <ul className="space-y-2">
            {rows.map((d) => (
              <li key={d.id} className="rounded-md border px-3 py-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <Badge variant={STATUS_META[d.status].variant}>{STATUS_META[d.status].label}</Badge>
                  <span className="text-muted-foreground">{d.source}</span>
                </div>
                <div className="mt-1 grid grid-cols-2 gap-x-4 gap-y-0.5 text-muted-foreground">
                  <span>Event time: {fmtTime(d.detected_at)}</span>
                  {typeof d.latency_ms === "number" && d.latency_ms > 0 && (
                    <span>Dwell: {(d.latency_ms / 1000).toFixed(1)}s</span>
                  )}
                </div>
                {d.note && <p className="mt-1 text-muted-foreground">{d.note}</p>}
                {d.query && (
                  <pre className="mt-1 overflow-auto rounded bg-muted px-2 py-1 font-mono">{d.query}</pre>
                )}
              </li>
            ))}
          </ul>
        )}
        {sigma && (
          <div className="space-y-1 border-t pt-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-muted-foreground">Suggested Sigma rule (starting point — tune the selection)</span>
              <CopyButton text={sigma} successMessage="Sigma rule copied" />
            </div>
            <pre className="max-h-[40vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">{sigma}</pre>
          </div>
        )}
        {!readOnly && (
          <div className="flex items-center gap-2 border-t pt-3">
            <Select value={manual} onValueChange={(v) => setManual(v as FindingDetection["status"])}>
              <SelectTrigger className="h-8 w-[160px] text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {MANUAL_STATUSES.map((st) => (
                  <SelectItem key={st} value={st} className="text-xs">
                    {STATUS_META[st].label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button size="sm" variant="secondary" onClick={record} disabled={saving}>
              Record manually
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
