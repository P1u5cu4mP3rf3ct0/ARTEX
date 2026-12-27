"use client";

import * as React from "react";
import { toast } from "sonner";
import { PlayIcon, RefreshCwIcon, ServerIcon, ShieldIcon, SquareIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api, type MCPServerStatus } from "@/lib/api";

function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="bg-muted/60 text-foreground/90 overflow-x-auto rounded-lg border p-3 text-xs leading-relaxed">
      <code>{children}</code>
    </pre>
  );
}

function uptime(startedAt: number): string {
  if (!startedAt) return "";
  const secs = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export default function MCPServerPage() {
  const [status, setStatus] = React.useState<MCPServerStatus | null>(null);
  const [addr, setAddr] = React.useState("0.0.0.0:8789");
  const [token, setToken] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [, force] = React.useState(0);

  const refresh = React.useCallback(async () => {
    try {
      const st = await api.mcpServerStatus();
      setStatus(st);
      if (st.addr) setAddr(st.addr);
    } catch {
      // backend unreachable — leave last known status
    }
  }, []);

  React.useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 5000);
    // re-render once a second so the uptime ticks while running
    const tick = setInterval(() => force((n) => n + 1), 1000);
    return () => {
      clearInterval(t);
      clearInterval(tick);
    };
  }, [refresh]);

  const start = async () => {
    setBusy(true);
    try {
      const st = await api.mcpServerStart(addr.trim(), token.trim());
      setStatus(st);
      toast.success("MCP server started");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not start MCP server");
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      const st = await api.mcpServerStop();
      setStatus(st);
      toast.success("MCP server stopped");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Could not stop MCP server");
    } finally {
      setBusy(false);
    }
  };

  const running = status?.running ?? false;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP · Server</h1>
        <p className="text-muted-foreground text-sm">
          Expose ARTEX&apos;s tools over MCP so Claude (or any MCP client) can drive the engagement —
          findings, assets, traffic — using your Claude subscription, with no API key on the ARTEX side.
        </p>
      </div>

      {/* ---- Live status + control ---- */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ServerIcon className="size-4" />
            HTTP MCP server
            {running ? (
              <Badge className="bg-emerald-600 hover:bg-emerald-600">Running</Badge>
            ) : (
              <Badge variant="secondary">Stopped</Badge>
            )}
            <Button
              variant="ghost"
              size="icon"
              className="ml-auto size-7"
              onClick={() => void refresh()}
              title="Refresh status"
            >
              <RefreshCwIcon className="size-4" />
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
            <div>
              <div className="text-muted-foreground text-xs">Status</div>
              <div className="font-medium">{running ? "Running" : "Stopped"}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">Address</div>
              <div className="font-mono text-xs">{status?.addr || "—"}{status?.path ?? ""}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">Tools exposed</div>
              <div className="font-medium">{running ? status?.tool_count ?? 0 : "—"}</div>
            </div>
            <div>
              <div className="text-muted-foreground text-xs">Uptime</div>
              <div className="font-medium">{running ? uptime(status?.started_at ?? 0) : "—"}</div>
            </div>
          </div>

          <div className="flex items-center gap-2 text-sm">
            <ShieldIcon className="size-4 shrink-0" />
            {running ? (
              status?.has_token ? (
                <span className="text-muted-foreground">
                  Protected with a Bearer token — clients must send{" "}
                  <code className="text-xs">Authorization: Bearer &lt;token&gt;</code>.
                </span>
              ) : (
                <span className="text-amber-600 dark:text-amber-500">
                  No token set — anyone who can reach the port can call the tools. Fine on localhost; set a
                  token below before exposing it wider.
                </span>
              )
            ) : (
              <span className="text-muted-foreground">
                Set a bind address and an optional Bearer token, then start the server.
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="mcp-addr">Bind address</Label>
              <Input
                id="mcp-addr"
                value={addr}
                onChange={(e) => setAddr(e.target.value)}
                disabled={running || busy}
                placeholder="0.0.0.0:8789"
                className="font-mono text-sm"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="mcp-token">Bearer token (optional)</Label>
              <Input
                id="mcp-token"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                disabled={running || busy}
                placeholder="leave empty for no auth"
                className="font-mono text-sm"
              />
            </div>
          </div>

          <div className="flex gap-2">
            {running ? (
              <Button variant="destructive" onClick={() => void stop()} disabled={busy}>
                <SquareIcon className="size-4" /> Stop
              </Button>
            ) : (
              <Button onClick={() => void start()} disabled={busy}>
                <PlayIcon className="size-4" /> Start
              </Button>
            )}
          </div>
          <p className="text-muted-foreground text-xs">
            In the dev Docker stack this listens inside the container and is mapped to{" "}
            <code className="text-xs">127.0.0.1:8789</code> on your host. The stdio transport below is a
            separate path — it&apos;s launched on demand by Claude Code and doesn&apos;t need this server.
          </p>
        </CardContent>
      </Card>

      {/* ---- Step 1: sign in ---- */}
      <Card>
        <CardHeader>
          <CardTitle>Step 1 — Sign Claude in with your subscription</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p>
            The MCP server lets an external model <em>use</em> ARTEX&apos;s tools, but the model itself still
            needs to be authenticated. The point of this mode is to drive ARTEX with your{" "}
            <strong>Claude Pro/Max subscription</strong> instead of a pay-per-token API key.
          </p>
          <p>
            Claude Code is the client that connects to ARTEX. Log it in once with your Anthropic account:
          </p>
          <CodeBlock>{`# install once (Node 18+):
npm install -g @anthropic-ai/claude-code

# sign in with your Claude subscription (opens a browser):
claude auth login`}</CodeBlock>
          <p>
            Choose <strong>&quot;Subscription&quot;</strong> (not an API key) when prompted. The login is stored
            in your home directory (<code className="text-xs">~/.claude</code>), so you only do this once per
            machine; Claude Code refreshes the session itself afterwards.
          </p>
          <p className="text-amber-600 dark:text-amber-500">
            Make sure <code className="text-xs">ANTHROPIC_API_KEY</code> is <strong>not</strong> set in your
            environment — if it is, Claude Code uses the API (and bills tokens) instead of your subscription.
            Unset it with <code className="text-xs">unset ANTHROPIC_API_KEY</code> before running.
          </p>
          <p className="text-muted-foreground">
            This is the compliant, no-API-key path: your subscription authenticates the model, and ARTEX
            exposes its tools to it over MCP. It does not extract or reuse any OAuth token.
          </p>
        </CardContent>
      </Card>

      {/* ---- Step 2: declare ARTEX as an MCP server ---- */}
      <Card>
        <CardHeader>
          <CardTitle>Step 2 — Point Claude at ARTEX</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p>
            Add ARTEX to a <code className="text-xs">.mcp.json</code> in your working directory. Pick the
            transport that matches how you run ARTEX.
          </p>

          <div>
            <div className="mb-1 font-medium">A. ARTEX in Docker (stdio) — recommended</div>
            <CodeBlock>{`{
  "mcpServers": {
    "artex": {
      "command": "docker",
      "args": [
        "compose", "-f", "docker-compose.dev.yml",
        "exec", "-T", "artex",
        "/app/artex", "serve-mcp", "--stdio"
      ]
    }
  }
}`}</CodeBlock>
          </div>

          <div>
            <div className="mb-1 font-medium">B. ARTEX binary (stdio)</div>
            <CodeBlock>{`{
  "mcpServers": {
    "artex": {
      "command": "/path/to/artex",
      "args": ["serve-mcp", "--stdio"]
    }
  }
}`}</CodeBlock>
          </div>

          <div>
            <div className="mb-1 font-medium">C. HTTP transport — the server you start above</div>
            <CodeBlock>{`{
  "mcpServers": {
    "artex": {
      "type": "http",
      "url": "http://127.0.0.1:8789/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}`}</CodeBlock>
            <p className="text-muted-foreground mt-1 text-xs">
              Use this when the server above shows <strong>Running</strong>. Drop the{" "}
              <code className="text-xs">headers</code> block if you started it without a token.
            </p>
          </div>
        </CardContent>
      </Card>

      {/* ---- Step 3: run ---- */}
      <Card>
        <CardHeader>
          <CardTitle>Step 3 — Run an engagement</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p>From the directory with your {".mcp.json"}, start Claude Code and let it use ARTEX&apos;s tools:</p>
          <CodeBlock>{`claude

# then, in the session:
> Use the artex tools. Call graph_overview to see the current
> engagement, then enumerate assets for example.com and report
> any findings you confirm.`}</CodeBlock>
          <p className="text-muted-foreground">
            Claude discovers ARTEX&apos;s tools automatically (asset CRUD, findings lifecycle, traffic/evidence
            lookup) and operates the engagement through them — everything it does shows up here in the UI.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
