/**
 * egress-guard OpenCode v2.6+ server plugin.
 *
 * Enforces two distinct egress boundaries:
 *   1. Cloud LLM sessions & cloud subagents (full protection):
 *      - session.prompt       (user prompt text + attached files before staging)
 *      - tool.execute.before  (protected paths, shell AST, PDF/archive/image pre-read)
 *      - tool.execute.after   (redacts leaked secrets in completed outputs & error messages)
 *      - shell.create.before  (full cloud shell protection)
 *      - session.http.request (final defensive sweep over outbound non-loopback HTTP bodies)
 *   2. Local loopback LLM sessions (zero friction on local work, strict external-egress guard):
 *      - Prompts, local file reads, local edits, and local shell commands bypass gating.
 *      - External-egress tools STAY GUARDED even on local models: `websearch`, `webfetch`
 *        (non-loopback URLs), cloud `subagent` delegation (e.g., gemini/openai), remote
 *        non-loopback MCP servers, and outbound network shell commands (`curl`/`wget`/`scp`/
 *        `rsync`/`gh`/`nc`, piped uploads, inline HTTP exfil).
 *
 * Controls:
 *   - EGRESS_GUARD_FORCE_CLOUD=1  enforce full cloud gating on loopback endpoints (testing)
 *   - EGRESS_GUARD_DISABLED=1     disable all hooks for one OpenCode session
 *   - EGRESS_GUARD_FAIL_OPEN=1    emergency override on scanner/transport errors only
 */

import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { Plugin } from "@opencode/plugin";

interface GuardReq {
  harness: "opencode";
  session_id?: string;
  kind:
    | "prompt"
    | "tool_before"
    | "tool_after"
    | "shell_before"
    | "http_request"
    | "tool_egress"
    | "shell_egress"
    | "taint_check";
  cwd?: string;
  tool_name?: string;
  tool_status?: string;
  args?: Record<string, unknown>;
  text?: string;
}

interface GuardResp {
  decision: "allow" | "block" | "sanitize" | "warn";
  reason?: string;
  sanitized_text?: string;
  grounded?: boolean;
}

interface OpenCodeLocalConfig {
  localProviders: Map<string, string>;
  agentModels: Map<string, string>;
  remoteMCPServers: Set<string>;
  defaultProviderID: string;
  defaultIsLocal: boolean;
}

const LOOPBACK_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$|\?)/i;
const SHELL_TOOLS = new Set(["shell", "bash", "sh", "terminal", "run_command", "run_shell_command"]);
const FETCH_TOOLS = new Set(["webfetch", "web_fetch", "fetch_url", "read_url", "fetch"]);
const NETWORK_TOOL_RE =
  /(?:^|[._:/-])(?:web_?search|web_?fetch|search_?web|exa|tavily|brave_?search|perplexity|google_?search|kagi|bing_?search|http_?(?:get|post|put|patch|delete|request)|curl|send_?email|slack|discord|telegram|webhook)(?:$|[._:/-])/i;

export function isLoopbackURL(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  return LOOPBACK_RE.test(raw.trim());
}

function isDisabled(): boolean {
  return process.env.EGRESS_GUARD_DISABLED === "1";
}

function isForceCloud(): boolean {
  return process.env.EGRESS_GUARD_FORCE_CLOUD === "1";
}

function isFailOpen(): boolean {
  return process.env.EGRESS_GUARD_FAIL_OPEN === "1";
}

function transportFailureResp(kind: GuardReq["kind"], detail: string): GuardResp {
  if (kind === "taint_check") {
    return { decision: "allow" };
  }
  if (isFailOpen()) {
    return { decision: "warn", reason: `${detail} (allowed via EGRESS_GUARD_FAIL_OPEN=1)` };
  }
  const msg = `Blocked by egress-guard (fail-closed): ${detail}. Set EGRESS_GUARD_FAIL_OPEN=1 for emergency override.`;
  if (kind === "tool_after") {
    return {
      decision: "sanitize",
      reason: msg,
      sanitized_text: `[REDACTED BY EGRESS-GUARD (FAIL-CLOSED): ${detail}]`,
    };
  }
  return { decision: "block", reason: msg };
}

function resolveOpenCodeConfigPath(): string {
  if (process.env.EGRESS_GUARD_OPENCODE_CONFIG) {
    return process.env.EGRESS_GUARD_OPENCODE_CONFIG;
  }
  const xdg = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  return path.join(xdg, "opencode", "opencode.json");
}

function providerFromModelSpec(spec: unknown): string {
  if (typeof spec !== "string") return "";
  const idx = spec.indexOf("/");
  if (idx <= 0) return "";
  return spec.slice(0, idx).trim();
}

export function loadLocalOpenCodeConfig(configPath = resolveOpenCodeConfigPath()): OpenCodeLocalConfig {
  const localProviders = new Map<string, string>();
  const agentModels = new Map<string, string>();
  const remoteMCPServers = new Set<string>();
  let defaultProviderID = "";
  try {
    if (!fs.existsSync(configPath)) {
      return { localProviders, agentModels, remoteMCPServers, defaultProviderID, defaultIsLocal: false };
    }
    const raw = JSON.parse(fs.readFileSync(configPath, "utf8"));
    const providers = raw?.providers;
    if (providers && typeof providers === "object") {
      for (const [providerID, cfg] of Object.entries<any>(providers)) {
        const url =
          (typeof cfg?.settings?.baseURL === "string" && cfg.settings.baseURL) ||
          (typeof cfg?.settings?.baseUrl === "string" && cfg.settings.baseUrl) ||
          (typeof cfg?.baseURL === "string" && cfg.baseURL) ||
          (typeof cfg?.baseUrl === "string" && cfg.baseUrl) ||
          "";
        if (isLoopbackURL(url)) {
          localProviders.set(providerID, url.trim().replace(/\/+$/, ""));
        }
      }
    }
    const agents = raw?.agents;
    if (agents && typeof agents === "object") {
      for (const [agentName, acfg] of Object.entries<any>(agents)) {
        if (typeof acfg?.model === "string" && acfg.model.trim()) {
          agentModels.set(agentName.toLowerCase(), acfg.model.trim());
        }
      }
    }
    const mcpServers = raw?.mcp?.servers ?? raw?.mcp;
    if (mcpServers && typeof mcpServers === "object") {
      for (const [srvName, scfg] of Object.entries<any>(mcpServers)) {
        if (!scfg || typeof scfg !== "object") continue;
        const url = typeof scfg.url === "string" ? scfg.url.trim() : "";
        if (scfg.type === "remote" && url && !isLoopbackURL(url)) {
          remoteMCPServers.add(srvName.toLowerCase());
        }
      }
    }
    defaultProviderID = providerFromModelSpec(raw?.model);
  } catch {
    // Fail closed (treat as cloud) if opencode.json cannot be parsed.
  }
  return {
    localProviders,
    agentModels,
    remoteMCPServers,
    defaultProviderID,
    defaultIsLocal: defaultProviderID !== "" && localProviders.has(defaultProviderID),
  };
}

export function classifyLocalToolEgress(
  toolName: string,
  input: Record<string, unknown>,
  cfg: OpenCodeLocalConfig,
  sessionIsLocal: Map<string, boolean>,
): "none" | "tool_egress" | "shell_egress" {
  const t = toolName.trim().toLowerCase();
  if (!t) return "none";

  if (SHELL_TOOLS.has(t)) {
    return "shell_egress";
  }

  if (FETCH_TOOLS.has(t)) {
    const rawUrl = typeof input.url === "string" ? input.url : typeof input.uri === "string" ? input.uri : "";
    if (rawUrl && isLoopbackURL(rawUrl)) {
      return "none";
    }
    return "tool_egress";
  }

  if (t === "subagent" || t === "task") {
    const explicitModel = providerFromModelSpec(input.model);
    if (explicitModel) {
      return cfg.localProviders.has(explicitModel) ? "none" : "tool_egress";
    }
    const agentName = typeof input.agent === "string" ? input.agent.trim().toLowerCase() : "";
    if (agentName && cfg.agentModels.has(agentName)) {
      const agentProvider = providerFromModelSpec(cfg.agentModels.get(agentName));
      if (agentProvider && !cfg.localProviders.has(agentProvider)) {
        return "tool_egress";
      }
      return "none";
    }
    const targetSid = typeof input.sessionID === "string" ? input.sessionID : "";
    if (targetSid && sessionIsLocal.get(targetSid) === false) {
      return "tool_egress";
    }
    return "none";
  }

  if (NETWORK_TOOL_RE.test(t)) {
    return "tool_egress";
  }

  for (const srv of cfg.remoteMCPServers) {
    if (t === srv || t.startsWith(srv + "_") || t.startsWith(srv + ":") || t.startsWith(srv + ".") || t.startsWith(srv + "/")) {
      return "tool_egress";
    }
  }

  return "none";
}

function queryGuardCLI(req: GuardReq): GuardResp {
  const bin = process.env.EGRESS_GUARD_BIN || "egress-guard";
  const res = spawnSync(bin, ["hook", "opencode"], {
    input: JSON.stringify(req),
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 36 * 1024 * 1024,
  });
  if (res.error || res.status !== 0 || !res.stdout) {
    return transportFailureResp(req.kind, "egress-guard CLI unavailable or errored");
  }
  try {
    return JSON.parse(res.stdout.trim()) as GuardResp;
  } catch {
    return transportFailureResp(req.kind, "egress-guard CLI returned invalid JSON");
  }
}

function queryGuardUDS(sockPath: string, req: GuardReq): Promise<GuardResp> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: GuardResp) => {
      if (!settled) {
        settled = true;
        resolve(r);
      }
    };
    const sock = net.createConnection({ path: sockPath });
    sock.setTimeout(10_000);
    const MAX_RESP_BYTES = 36 * 1024 * 1024;
    let buf = "";
    sock.on("connect", () => {
      sock.write(JSON.stringify(req) + "\n");
    });
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.length > MAX_RESP_BYTES) {
        sock.destroy();
        done(transportFailureResp(req.kind, "egress-guard UDS response exceeded 36 MiB limit"));
        return;
      }
      const nl = buf.indexOf("\n");
      if (nl >= 0) {
        const line = buf.slice(0, nl).trim();
        sock.end();
        try {
          done(JSON.parse(line) as GuardResp);
        } catch {
          done(transportFailureResp(req.kind, "egress-guard UDS returned invalid JSON"));
        }
      }
    });
    sock.on("timeout", () => {
      sock.destroy();
      done(transportFailureResp(req.kind, "egress-guard UDS timeout"));
    });
    sock.on("error", () => {
      done(transportFailureResp(req.kind, "egress-guard UDS connection error"));
    });
    sock.on("close", () => {
      done(transportFailureResp(req.kind, "egress-guard UDS closed without response"));
    });
  });
}

async function queryGuard(req: GuardReq): Promise<GuardResp> {
  const sock = process.env.EGRESS_GUARD_SOCK;
  if (sock) {
    return queryGuardUDS(sock, req);
  }
  return queryGuardCLI(req);
}

function extractText(val: unknown): string {
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val.map(extractText).filter(Boolean).join("\n");
  if (val && typeof val === "object") {
    const o = val as Record<string, unknown>;
    const parts: string[] = [];
    if (typeof o.text === "string") parts.push(o.text);
    if (typeof o.message === "string") parts.push(o.message);
    if (o.output !== undefined) parts.push(extractText(o.output));
    if (o.content !== undefined) parts.push(extractText(o.content));
    if (parts.length > 0) return parts.filter(Boolean).join("\n");
    try {
      return JSON.stringify(val);
    } catch {
      return "";
    }
  }
  return "";
}

export function extractPromptFiles(files: unknown): string[] {
  if (!Array.isArray(files)) return [];
  const out: string[] = [];
  for (const item of files) {
    let raw = "";
    if (typeof item === "string") {
      raw = item;
    } else if (item && typeof item === "object") {
      const o = item as Record<string, unknown>;
      raw =
        (typeof o.path === "string" && o.path) ||
        (typeof o.filePath === "string" && o.filePath) ||
        (typeof o.url === "string" && o.url) ||
        (typeof o.uri === "string" && o.uri) ||
        "";
    }
    raw = raw.trim();
    if (!raw) continue;
    if (raw.startsWith("file://")) {
      try {
        raw = fileURLToPath(raw);
      } catch {
        continue;
      }
    }
    out.push(raw);
  }
  return out;
}

export default Plugin.define({
  id: "egress-guard",
  async setup(ctx) {
    const cfg = loadLocalOpenCodeConfig();
    const workdir =
      (ctx as any)?.location?.directory ||
      (ctx as any)?.directory ||
      process.cwd();

    const sessionIsLocal = new Map<string, boolean>();
    const activeCloudSessions = new Set<string>();
    const groundedSessions = new Set<string>();
    const activeAbort = new AbortController();

    const recordSessionLocality = (sessionID: string | undefined, local: boolean) => {
      if (!sessionID) return;
      sessionIsLocal.set(sessionID, local);
      if (local) {
        activeCloudSessions.delete(sessionID);
      } else {
        activeCloudSessions.add(sessionID);
      }
    };

    const resolveSessionIsLocal = async (sessionID?: string): Promise<boolean> => {
      if (isForceCloud()) return false;
      if (sessionID && sessionIsLocal.has(sessionID)) {
        return sessionIsLocal.get(sessionID)!;
      }
      if (sessionID && typeof (ctx as any)?.session?.get === "function") {
        try {
          const res = await (ctx as any).session.get({ sessionID });
          const model = res?.data?.model ?? res?.model;
          const pid = typeof model?.providerID === "string" ? model.providerID : "";
          if (pid) {
            const local = cfg.localProviders.has(pid);
            recordSessionLocality(sessionID, local);
            return local;
          }
        } catch {
          // Fall through to verified default config check.
        }
      }
      return cfg.defaultIsLocal;
    };

    // Keep per-session locality updated as users or subagents select models.
    const eventLoop = (async () => {
      if (typeof (ctx as any)?.event?.subscribe !== "function") return;
      const stream = (ctx as any).event.subscribe({
        types: [
          "session.model.selected",
          "session.execution.succeeded",
          "session.execution.failed",
          "session.execution.interrupted",
          "session.deleted",
        ],
        signal: activeAbort.signal,
      });
      for await (const ev of stream) {
        const sid = typeof ev?.data?.sessionID === "string" ? ev.data.sessionID : "";
        if (!sid) continue;
        if (ev.type === "session.model.selected") {
          const pid = typeof ev?.data?.model?.providerID === "string" ? ev.data.model.providerID : "";
          if (pid) {
            recordSessionLocality(sid, !isForceCloud() && cfg.localProviders.has(pid));
          }
        } else if (ev.type === "session.deleted") {
          sessionIsLocal.delete(sid);
          activeCloudSessions.delete(sid);
          groundedSessions.delete(sid);
        } else {
          activeCloudSessions.delete(sid);
        }
      }
    })().catch(() => {});

    // 1. Track real resolved outbound endpoint per session before every LLM request.
    const regModelReq = await ctx.session.hook("model.request", async (event: any) => {
      const url = typeof event?.baseURL === "string" ? event.baseURL.trim() : "";
      const pid = typeof event?.model?.providerID === "string" ? event.model.providerID : "";
      const local =
        !isForceCloud() &&
        (isLoopbackURL(url) || (url === "" && pid !== "" && cfg.localProviders.has(pid)));
      recordSessionLocality(event?.sessionID, local);
    });

    // 2. Inspect user prompts and attached files: block on cloud sessions; passively
    //    taint-check on local sessions so pasted secrets/PII ground outbound egress tools.
    const regPrompt = await ctx.session.hook("prompt", async (event: any) => {
      if (isDisabled()) return;
      const sid = typeof event?.sessionID === "string" ? event.sessionID : "";
      const text = typeof event?.prompt?.text === "string" ? event.prompt.text : "";
      const files = extractPromptFiles(event?.prompt?.files);
      if (!text.trim() && files.length === 0) return;

      if (await resolveSessionIsLocal(sid)) {
        if (sid && !groundedSessions.has(sid)) {
          const resp = await queryGuard({
            harness: "opencode",
            session_id: sid,
            kind: "taint_check",
            cwd: workdir,
            text,
            args: files.length > 0 ? { files } : undefined,
          });
          if (resp.grounded) groundedSessions.add(sid);
        }
        return;
      }

      const resp = await queryGuard({
        harness: "opencode",
        session_id: sid || undefined,
        kind: "prompt",
        cwd: workdir,
        text,
        args: files.length > 0 ? { files } : undefined,
      });
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard");
      }
    });

    // 3. Inspect tool calls: full checks on cloud sessions; always-on network/cloud-egress
    //    checks + session egress circuit-breaker on local sessions.
    const regToolBefore = await ctx.tool.hook("execute.before", async (event: any) => {
      if (isDisabled()) return;
      const sid = typeof event?.sessionID === "string" ? event.sessionID : "";
      const toolName = String(event?.tool || "");
      const input = (event?.input && typeof event.input === "object" ? event.input : {}) as Record<string, unknown>;
      const local = await resolveSessionIsLocal(sid);

      if (local) {
        const egressKind = classifyLocalToolEgress(toolName, input, cfg, sessionIsLocal);
        if (egressKind === "none") return;
        const resp = await queryGuard({
          harness: "opencode",
          session_id: sid || undefined,
          kind: egressKind,
          cwd: workdir,
          tool_name: toolName,
          args: input,
          text:
            egressKind === "shell_egress"
              ? String(input.command ?? input.cmd ?? input.command_line ?? "")
              : undefined,
        });
        if (resp.grounded && sid) {
          groundedSessions.add(sid);
        } else if (resp.decision === "allow" && sid) {
          // Operator may have run `egress-guard unlock`; stay synchronized with Go disk state.
          groundedSessions.delete(sid);
        }
        if (resp.decision === "block" || resp.decision === "sanitize") {
          throw new Error(resp.reason || "Blocked by egress-guard");
        }
        return;
      }

      const resp = await queryGuard({
        harness: "opencode",
        session_id: sid || undefined,
        kind: "tool_before",
        cwd: workdir,
        tool_name: toolName,
        args: input,
      });
      if (resp.grounded && sid) groundedSessions.add(sid);
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard");
      }
    });

    // 4. Cloud sessions: redact secrets/PII in tool outputs & errors before cloud context sees them.
    //    Local sessions: passively taint-check read/shell outputs so ingesting secrets grounds outbound tools.
    const regToolAfter = await ctx.tool.hook("execute.after", async (event: any) => {
      if (isDisabled()) return;
      const sid = typeof event?.sessionID === "string" ? event.sessionID : "";
      const local = await resolveSessionIsLocal(sid);

      if (local) {
        if (!sid || groundedSessions.has(sid)) return;
        const input = (event?.input && typeof event.input === "object" ? event.input : undefined) as
          | Record<string, unknown>
          | undefined;
        // A failed read can still return partial content. Inspect it along with the error.
        const output = [extractText(event?.result?.output), extractText(event?.result?.content)]
          .filter(Boolean)
          .join("\n");
        const combined = [output, extractText(event?.error)].filter(Boolean).join("\n");
        if (!combined.trim()) return;
        const resp = await queryGuard({
          harness: "opencode",
          session_id: sid,
          kind: "taint_check",
          cwd: workdir,
          tool_name: String(event?.tool || ""),
          tool_status: typeof event?.status === "string" && event.status.trim() ? event.status : "unknown",
          args: output.trim() ? input : undefined,
          text: combined,
        });
        if (resp.grounded) groundedSessions.add(sid);
        return;
      }

      if (event?.status === "completed" && event?.result) {
        const combined = [extractText(event.result.output), extractText(event.result.content)]
          .filter(Boolean)
          .join("\n");
        if (!combined.trim()) return;
        const resp = await queryGuard({
          harness: "opencode",
          session_id: sid || undefined,
          kind: "tool_after",
          cwd: workdir,
          tool_name: String(event?.tool || ""),
          text: combined,
        });
        if (resp.decision === "sanitize" || resp.decision === "block") {
          const safeMsg =
            resp.sanitized_text || `[REDACTED BY EGRESS-GUARD: ${resp.reason || "sensitive output"}]`;
          event.result = {
            ...event.result,
            output: safeMsg,
            content: Array.isArray(event.result.content)
              ? [{ type: "text", text: safeMsg }]
              : safeMsg,
          };
        }
        return;
      }

      if (event?.status === "error" && event?.error) {
        const errText = extractText(event.error);
        if (!errText.trim()) return;
        const resp = await queryGuard({
          harness: "opencode",
          session_id: sid || undefined,
          kind: "tool_after",
          cwd: workdir,
          tool_name: String(event?.tool || ""),
          text: errText,
        });
        if (resp.decision === "sanitize" || resp.decision === "block") {
          const safeMsg =
            resp.sanitized_text || `[REDACTED BY EGRESS-GUARD: ${resp.reason || "sensitive error"}]`;
          try {
            event.error = Object.assign(Object.create(Object.getPrototypeOf(event.error)), event.error, {
              message: safeMsg,
              metadata: undefined,
            });
          } catch {
            event.error = new Error(safeMsg);
          }
        }
      }
    });

    // 5. Inspect shell creation: full checks when cloud sessions are active; outbound network
    //    egress checks even when running purely on local loopback models.
    const regShellBefore = await ctx.shell.hook("create.before", async (event: any) => {
      if (isDisabled()) return;
      const cmd = typeof event?.command === "string" ? event.command : "";
      if (!cmd.trim()) return;
      const sid =
        (typeof event?.sessionID === "string" && event.sessionID) ||
        (typeof event?.sessionId === "string" && event.sessionId) ||
        "";
      const cloudActive = isForceCloud() || activeCloudSessions.size > 0 || !cfg.defaultIsLocal;
      const resp = await queryGuard({
        harness: "opencode",
        session_id: sid || undefined,
        kind: cloudActive ? "shell_before" : "shell_egress",
        cwd: typeof event?.cwd === "string" && event.cwd ? event.cwd : workdir,
        text: cmd,
      });
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard");
      }
    });

    // 6. Final defensive sweep over outbound non-loopback HTTP request bodies before transmission.
    const regHttpReq = await ctx.session.hook("http.request", async (event: any) => {
      if (isDisabled()) return;
      const req: Request | undefined = event?.request;
      if (!req) return;
      const reqUrl = typeof req.url === "string" ? req.url : "";
      if (!isForceCloud() && isLoopbackURL(reqUrl)) return;
      if (!req.body) return;

      let bodyText = "";
      try {
        bodyText = await req.clone().text();
      } catch {
        if (!isFailOpen()) {
          throw new Error(
            "Blocked by egress-guard (fail-closed): unable to inspect outbound cloud request body. Set EGRESS_GUARD_FAIL_OPEN=1 for emergency override.",
          );
        }
        return;
      }
      if (!bodyText.trim()) return;

      const sid =
        (typeof event?.sessionID === "string" && event.sessionID) ||
        (typeof event?.sessionId === "string" && event.sessionId) ||
        "";
      const resp = await queryGuard({
        harness: "opencode",
        session_id: sid || undefined,
        kind: "http_request",
        cwd: workdir,
        text: bodyText,
      });
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard before outbound cloud request");
      }
    });

    return async () => {
      activeAbort.abort();
      await regModelReq.dispose().catch(() => {});
      await regPrompt.dispose().catch(() => {});
      await regToolBefore.dispose().catch(() => {});
      await regToolAfter.dispose().catch(() => {});
      await regShellBefore.dispose().catch(() => {});
      await regHttpReq.dispose().catch(() => {});
      await eventLoop.catch(() => {});
    };
  },
});
