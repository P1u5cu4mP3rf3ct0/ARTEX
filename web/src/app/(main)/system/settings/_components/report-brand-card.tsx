"use client";

import * as React from "react";

import { FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { ReportBrand } from "@/lib/types";

// Branding for the client-facing deliverable report (cover page + footer).
export function ReportBrandCard() {
  const [brand, setBrand] = React.useState<ReportBrand>({});
  const [saving, setSaving] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    api
      .getReportBrand()
      .then(setBrand)
      .catch(() => {
        // No branding set yet is fine.
      })
      .finally(() => setLoaded(true));
  }, []);

  const set = (k: keyof ReportBrand, v: string) => setBrand((b) => ({ ...b, [k]: v }));

  const save = async () => {
    setSaving(true);
    try {
      setBrand(await api.putReportBrand(brand));
      toast.success("Report branding saved");
    } catch (e) {
      toast.error(`Could not save: ${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <FileTextIcon className="size-4" />
          Report branding
        </CardTitle>
        <CardDescription>
          Shown on the cover of the print-ready (PDF) assessment report, under a task&apos;s Report tab.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-2 gap-4">
          <div className="grid gap-2">
            <Label htmlFor="rb-org">Prepared by (your org)</Label>
            <Input id="rb-org" placeholder="Acme Security" value={brand.org_name ?? ""} onChange={(e) => set("org_name", e.target.value)} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="rb-client">Prepared for (client)</Label>
            <Input id="rb-client" placeholder="Client name" value={brand.client_name ?? ""} onChange={(e) => set("client_name", e.target.value)} />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div className="grid gap-2">
            <Label htmlFor="rb-accent">Accent color</Label>
            <Input id="rb-accent" type="color" value={brand.accent || "#4f46e5"} onChange={(e) => set("accent", e.target.value)} className="h-10 w-20 p-1" />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="rb-logo">Logo URL (optional)</Label>
            <Input id="rb-logo" placeholder="https://… or data: URI" value={brand.logo_url ?? ""} onChange={(e) => set("logo_url", e.target.value)} />
          </div>
        </div>
        <Button onClick={save} disabled={!loaded || saving}>
          {saving ? "Saving…" : "Save branding"}
        </Button>
      </CardContent>
    </Card>
  );
}
