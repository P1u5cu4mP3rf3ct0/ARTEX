"use client";

import * as React from "react";

import { RadarIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { SIEMConfig } from "@/lib/types";

// Purple-team SIEM connection. Checks whether the blue team logged or alerted on
// an action behind a finding. {host} in a search is replaced with the finding's
// target. Alert-search hits => "detected"; event-search hits => "logged".
export function SIEMCard() {
  const [cfg, setCfg] = React.useState<SIEMConfig>({});
  const [token, setToken] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    api
      .getSIEMConfig()
      .then((c) => setCfg(c))
      .catch(() => {
        // No SIEM configured yet is fine; start from an empty form.
      })
      .finally(() => setLoaded(true));
  }, []);

  const save = async () => {
    setSaving(true);
    try {
      const body = { ...cfg, ...(token.trim() ? { token: token.trim() } : {}) };
      const next = await api.putSIEMConfig(body);
      setCfg(next);
      setToken("");
      toast.success("SIEM configuration saved");
    } catch (e) {
      toast.error(`Could not save: ${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const set = (k: keyof SIEMConfig, v: unknown) => setCfg((c) => ({ ...c, [k]: v }));

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <RadarIcon className="size-4" />
          Purple team — SIEM
        </CardTitle>
        <CardDescription>
          Connect Splunk so ARTEX can check whether your defenders saw each finding. Use {"{host}"} as the target
          placeholder in the searches.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-2">
          <Label htmlFor="siem-url">Splunk search API URL</Label>
          <Input
            id="siem-url"
            placeholder="https://splunk.internal:8089"
            value={cfg.url ?? ""}
            onChange={(e) => set("url", e.target.value)}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="siem-token">Bearer token {cfg.token_set && <span className="text-xs text-muted-foreground">(saved — leave blank to keep)</span>}</Label>
          <Input
            id="siem-token"
            type="password"
            placeholder={cfg.token_set ? "••••••••" : "Splunk REST token"}
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        </div>
        <div className="flex items-center justify-between">
          <Label htmlFor="siem-insecure" className="font-normal">
            Skip TLS verification (self-signed lab cert)
          </Label>
          <Switch id="siem-insecure" checked={!!cfg.insecure} onCheckedChange={(v) => set("insecure", v)} />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="siem-alert">Alert search (optional — hits mean &quot;detected&quot;)</Label>
          <Input
            id="siem-alert"
            placeholder="index=notable {host}"
            value={cfg.alert_search ?? ""}
            onChange={(e) => set("alert_search", e.target.value)}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="siem-event">Event search (hits mean &quot;logged&quot;)</Label>
          <Input
            id="siem-event"
            placeholder="index=* {host}"
            value={cfg.event_search ?? ""}
            onChange={(e) => set("event_search", e.target.value)}
          />
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div className="grid gap-2">
            <Label htmlFor="siem-lookback">Lookback (min before finding)</Label>
            <Input
              id="siem-lookback"
              type="number"
              value={cfg.lookback_min ?? 5}
              onChange={(e) => set("lookback_min", Number(e.target.value))}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="siem-window">Window (min after finding)</Label>
            <Input
              id="siem-window"
              type="number"
              value={cfg.window_min ?? 60}
              onChange={(e) => set("window_min", Number(e.target.value))}
            />
          </div>
        </div>
        <Button onClick={save} disabled={!loaded || saving}>
          {saving ? "Saving…" : "Save SIEM configuration"}
        </Button>
      </CardContent>
    </Card>
  );
}
