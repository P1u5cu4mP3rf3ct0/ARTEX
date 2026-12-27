"use client";

import * as React from "react";

import { RadarIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { api } from "@/lib/api";
import type { PurpleCoverage } from "@/lib/types";

// Purple-team coverage: how much of the offensive activity the blue team saw,
// broken down by ATT&CK technique. Reads GET /api/purple/coverage.
const STATUS_ORDER = ["detected", "logged", "not_detected", "inconclusive", "unknown"] as const;
const STATUS_LABEL: Record<string, string> = {
  detected: "Detected",
  logged: "Logged only",
  not_detected: "Not detected",
  inconclusive: "Inconclusive",
  unknown: "Unchecked",
};
const STATUS_TONE: Record<string, string> = {
  detected: "bg-emerald-500",
  logged: "bg-amber-500",
  not_detected: "bg-red-500",
  inconclusive: "bg-muted-foreground/40",
  unknown: "bg-muted-foreground/20",
};

function pct(n: number, total: number) {
  return total > 0 ? Math.round((n / total) * 100) : 0;
}

export default function PurpleTeamPage() {
  const [cov, setCov] = React.useState<PurpleCoverage | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setCov(await api.purpleCoverage());
    } catch (e) {
      toast.error(`Could not load coverage: ${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const total = cov?.total_findings ?? 0;
  const byStatus = cov?.by_status ?? {};
  const techniques = cov?.techniques ?? [];
  const seen = (byStatus.detected ?? 0) + (byStatus.logged ?? 0);

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex items-center gap-2">
        <SidebarTrigger />
        <RadarIcon className="size-5" />
        <h1 className="text-lg font-semibold">Purple team coverage</h1>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Detection summary</CardTitle>
          <CardDescription>
            Of {total} findings, the blue team had some visibility into {seen} ({pct(seen, total)}%).
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex h-3 w-full overflow-hidden rounded-full">
            {STATUS_ORDER.map((st) => {
              const n = byStatus[st] ?? 0;
              if (n === 0) return null;
              return <div key={st} className={STATUS_TONE[st]} style={{ width: `${pct(n, total)}%` }} title={`${STATUS_LABEL[st]}: ${n}`} />;
            })}
          </div>
          <div className="flex flex-wrap gap-3 text-xs">
            {STATUS_ORDER.map((st) => (
              <span key={st} className="flex items-center gap-1.5">
                <span className={`inline-block size-2.5 rounded-full ${STATUS_TONE[st]}`} />
                {STATUS_LABEL[st]}: {byStatus[st] ?? 0}
              </span>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">ATT&CK technique coverage</CardTitle>
          <CardDescription>Techniques exercised by findings, and how many the blue team saw. Blind spots first.</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="text-sm text-muted-foreground">Loading…</p>
          ) : techniques.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No ATT&CK-tagged findings yet. Tag findings with technique ids (e.g. T1190) to see coverage here.
            </p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="py-2 font-medium">Technique</th>
                  <th className="py-2 font-medium">Findings</th>
                  <th className="py-2 font-medium">Seen</th>
                  <th className="py-2 font-medium">Coverage</th>
                </tr>
              </thead>
              <tbody>
                {techniques.map((t) => {
                  const coverage = pct(t.detected, t.findings);
                  return (
                    <tr key={t.technique} className="border-b last:border-0">
                      <td className="py-2">
                        <a
                          className="font-mono text-primary hover:underline"
                          href={`https://attack.mitre.org/techniques/${t.technique.replace(".", "/")}/`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {t.technique}
                        </a>
                      </td>
                      <td className="py-2">{t.findings}</td>
                      <td className="py-2">{t.detected}</td>
                      <td className="py-2">
                        <div className="flex items-center gap-2">
                          <div className="h-2 w-24 overflow-hidden rounded-full bg-muted">
                            <div
                              className={coverage === 0 ? "bg-red-500" : coverage < 100 ? "bg-amber-500" : "bg-emerald-500"}
                              style={{ width: `${coverage}%`, height: "100%" }}
                            />
                          </div>
                          <Badge variant={coverage === 0 ? "destructive" : coverage < 100 ? "secondary" : "default"}>{coverage}%</Badge>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
