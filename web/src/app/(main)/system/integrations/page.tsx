"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

// Página "Integraciones": un vistazo único y de SOLO LECTURA de todo lo que
// ARTEX puede conectar, para que cualquiera vea de un golpe qué hay disponible,
// cómo se activa y dónde se configura. No cambia nada: solo informa y enlaza.
//
// Es un catálogo estático a propósito (sin llamadas a la API): simple, robusto y
// siempre coincide con lo que el binario soporta. El estado "en vivo" de cada
// pieza se gestiona en su sitio (variables de entorno o la página enlazada).

type Setup = { label: string; value: string };

type Integration = {
  name: string;
  phase: string;
  summary: string;
  status: string; // texto del badge
  statusTone: "on" | "env" | "soon"; // color del badge
  howto: string;
  setup?: Setup[]; // pares clave→valor (variables, flags…)
  configuredAt?: { label: string; href: string }; // dónde se configura en la UI
};

const INTEGRATIONS: Integration[] = [
  {
    name: "Modo servidor MCP (Claude sin API key)",
    phase: "Fase 1",
    summary:
      "ARTEX se expone como servidor MCP y Claude Code lo conduce usando tu suscripción Pro/Max. Sin API key y dentro de las condiciones de uso.",
    status: "CLI · sin API key",
    statusTone: "on",
    howto:
      "Inicia sesión en Claude Code con tu suscripción (claude auth login), arranca ARTEX en modo MCP y declara el servidor en Claude Code.",
    setup: [
      { label: "Arranque", value: "artex serve-mcp --stdio --pg <DSN> --proxy 127.0.0.1:8788" },
      { label: "Claude Code (.mcp.json)", value: '"artex": { "command": "artex", "args": ["serve-mcp","--stdio"] }' },
      { label: "Login", value: "claude auth login  (sin ANTHROPIC_API_KEY en el entorno)" },
    ],
  },
  {
    name: "OpenTelemetry",
    phase: "Fase 2",
    summary:
      "Emite trazas y métricas por OTLP a un OpenTelemetry Collector, que las reparte al SIEM y a donde quieras. Un span por tool call y contador de findings por severidad.",
    status: "Por variables de entorno",
    statusTone: "env",
    howto:
      "Actívalo con ARTEX_OTEL=1 y apunta al Collector. Apagado es no-op (coste cero).",
    setup: [
      { label: "ARTEX_OTEL", value: "1" },
      { label: "OTEL_EXPORTER_OTLP_ENDPOINT", value: "http://otel-collector:4318" },
      { label: "OTEL_RESOURCE_ATTRIBUTES", value: "deployment.environment=pentest-lab" },
    ],
  },
  {
    name: "Splunk (HTTP Event Collector)",
    phase: "Fase 3",
    summary:
      "Envía cada finding al HEC de Splunk como evento JSON (sourcetype artex:finding), con el token enmascarado. Correlación y notables para el SOC.",
    status: "En Notificaciones",
    statusTone: "on",
    howto:
      "Añade un canal de tipo 'Splunk (HEC)' en Notificaciones: URL del HEC, token y, opcionalmente, index/sourcetype.",
    configuredAt: { label: "Ir a Notificaciones →", href: "/system/notify" },
  },
  {
    name: "Wazuh",
    phase: "Fase 4",
    summary:
      "Enviará los findings a Wazuh (fichero JSON que recoge el agente, o syslog/Indexer), con decoders y reglas que mapean severidad → level y la técnica MITRE ATT&CK.",
    status: "Próximamente",
    statusTone: "soon",
    howto: "En preparación. El diseño vive en docs/integrations/wazuh.md.",
  },
  {
    name: "Canales de notificación",
    phase: "Base",
    summary:
      "Además de Splunk, ARTEX puede avisar por DingTalk, Feishu, WeChat Work, Telegram, Email y Webhook genérico. Un finding puede disparar varios canales.",
    status: "En Notificaciones",
    statusTone: "on",
    howto: "Gestiona todos los canales, su filtrado por severidad y su límite de tasa en la página de Notificaciones.",
    configuredAt: { label: "Ir a Notificaciones →", href: "/system/notify" },
  },
];

function toneClasses(tone: Integration["statusTone"]): string {
  switch (tone) {
    case "on":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
    case "env":
      return "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400";
    default:
      return "border-muted-foreground/30 bg-muted text-muted-foreground";
  }
}

export default function IntegrationsPage() {
  return (
    <div className="space-y-6 p-4 md:p-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">Integraciones</h1>
        <p className="text-sm text-muted-foreground">
          Todo lo que ARTEX puede conectar, de un vistazo: qué hay disponible, cómo se activa y dónde se configura.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {INTEGRATIONS.map((it) => (
          <Card key={it.name} className="flex flex-col">
            <CardHeader>
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="text-base">{it.name}</CardTitle>
                  <span className="text-xs text-muted-foreground">{it.phase}</span>
                </div>
                <Badge variant="outline" className={toneClasses(it.statusTone)}>
                  {it.status}
                </Badge>
              </div>
              <CardDescription className="pt-2">{it.summary}</CardDescription>
            </CardHeader>
            <CardContent className="mt-auto space-y-3">
              <p className="text-sm text-muted-foreground">{it.howto}</p>

              {it.setup ? (
                <dl className="space-y-1 rounded-md border bg-muted/40 p-3 font-mono text-xs">
                  {it.setup.map((s) => (
                    <div key={s.label} className="flex flex-col gap-0.5 sm:flex-row sm:gap-2">
                      <dt className="shrink-0 text-muted-foreground">{s.label}:</dt>
                      <dd className="break-all">{s.value}</dd>
                    </div>
                  ))}
                </dl>
              ) : null}

              {it.configuredAt ? (
                <a
                  href={it.configuredAt.href}
                  className="inline-block text-sm font-medium text-primary hover:underline"
                >
                  {it.configuredAt.label}
                </a>
              ) : null}
            </CardContent>
          </Card>
        ))}
      </div>

      <p className="text-xs text-muted-foreground">
        Esta página solo informa. Para cambiar una configuración, usa su enlace o la variable de entorno indicada.
      </p>
    </div>
  );
}
