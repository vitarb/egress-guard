/**
 * egress-guard Pi extension (Pi 1.7+).
 *
 * Protects cloud model sessions (both normal `pi` with cloud providers and
 * `pi-safe --cloud`) against accidental disclosure of credentials, protected
 * files, and operator-configured PII across:
 *   - input (raw user prompt before expansion)
 *   - tool_call (protected file paths & shell commands)
 *   - user_bash (interactive `!` shell commands)
 *   - tool_result (sanitizes leaked secrets in tool outputs)
 *   - context_with_system (catches expanded templates, systemPrompt, & replayed history)
 *   - before_provider_request (final defensive sweep over OpenAI Chat, OpenAI Responses,
 *     Anthropic, and Gemini payload schemas)
 *
 * Fail-closed policy:
 *   - In cloud sessions, scanner transport errors, timeouts, EOF/close, or invalid JSON
 *     fail CLOSED (block/sanitize) so a broken helper or oversized dump never silently
 *     bypasses protection.
 *   - Set EGRESS_GUARD_FAIL_OPEN=1 as an explicit operator emergency override if needed.
 *   - Verified managed local models (strictly matched against ~/.pi/agent/models.json
 *     loopback endpoints; never trusting `*-local` names alone) bypass cloud gating.
 */

import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";

interface PiGuardReq {
  session_id?: string;
  kind:
    | "input"
    | "tool_call"
    | "user_bash"
    | "tool_result"
    | "context"
    | "request"
    | "tool_egress"
    | "shell_egress"
    | "taint_check";
  cwd?: string;
  tool_name?: string;
  args?: Record<string, unknown>;
  text?: string;
}

const PI_LOOPBACK_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$|\?)/i;
const PI_SHELL_TOOLS = new Set(["bash", "shell", "sh", "terminal", "run_command", "run_shell_command"]);
const PI_FETCH_TOOLS = new Set(["webfetch", "web_fetch", "fetch_url", "read_url", "fetch"]);
const PI_NETWORK_TOOL_RE =
  /(?:^|[._:/-])(?:web_?search|web_?fetch|search_?web|exa|tavily|brave_?search|perplexity|google_?search|kagi|bing_?search|http_?(?:get|post|put|patch|delete|request)|curl|send_?email|slack|discord|telegram|webhook)(?:$|[._:/-])/i;

function classifyLocalPiToolEgress(toolName: string, input: Record<string, unknown>): "none" | "tool_egress" | "shell_egress" {
  const t = toolName.trim().toLowerCase();
  if (!t) return "none";
  if (PI_SHELL_TOOLS.has(t)) return "shell_egress";
  if (PI_FETCH_TOOLS.has(t)) {
    const rawUrl = typeof input.url === "string" ? input.url : typeof input.uri === "string" ? input.uri : "";
    if (rawUrl && PI_LOOPBACK_RE.test(rawUrl.trim())) return "none";
    return "tool_egress";
  }
  if (PI_NETWORK_TOOL_RE.test(t)) return "tool_egress";
  return "none";
}

interface PiGuardResp {
  decision: "allow" | "block" | "sanitize" | "warn";
  reason?: string;
  sanitized_text?: string;
  grounded?: boolean;
}

function isFailOpen(): boolean {
  return process.env.EGRESS_GUARD_FAIL_OPEN === "1";
}

function transportFailureResp(kind: PiGuardReq["kind"], detail: string): PiGuardResp {
  if (kind === "taint_check") {
    return { decision: "allow" };
  }
  if (isFailOpen()) {
    return { decision: "warn", reason: `${detail} (allowed via EGRESS_GUARD_FAIL_OPEN=1)` };
  }
  const msg = `Blocked by egress-guard (fail-closed): ${detail}. Set EGRESS_GUARD_FAIL_OPEN=1 for emergency override.`;
  if (kind === "tool_result" || kind === "context" || kind === "request") {
    return {
      decision: "sanitize",
      reason: msg,
      sanitized_text: `[REDACTED BY EGRESS-GUARD (FAIL-CLOSED): ${detail}]`,
    };
  }
  return { decision: "block", reason: msg };
}

function loadManagedLocalEndpoints(): Map<string, string> {
  const endpoints = new Map<string, string>();
  const modelsPath =
    process.env.EGRESS_GUARD_LOCAL_MODELS ||
    path.join(os.homedir(), ".pi", "agent", "models.json");
  try {
    if (!fs.existsSync(modelsPath)) return endpoints;
    const raw = JSON.parse(fs.readFileSync(modelsPath, "utf8"));
    const providers = raw?.providers && typeof raw.providers === "object" ? raw.providers : raw;
    if (!providers || typeof providers !== "object") return endpoints;
    for (const [provName, provCfg] of Object.entries<any>(providers)) {
      const baseUrl = typeof provCfg?.baseUrl === "string" ? provCfg.baseUrl.trim() : "";
      if (!baseUrl) continue;
      if (/^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(baseUrl)) {
        endpoints.set(provName, baseUrl);
      }
    }
  } catch {
    // Fail closed (treat as cloud) if models.json cannot be parsed.
  }
  return endpoints;
}

function isVerifiedManagedLocalModel(ctx: any, managed: Map<string, string>): boolean {
  if (process.env.EGRESS_GUARD_FORCE_CLOUD === "1") return false;
  const model = ctx?.model;
  if (!model || typeof model !== "object") return false;
  const provider = typeof model.provider === "string" ? model.provider : "";
  const baseUrl = typeof model.baseUrl === "string" ? model.baseUrl.trim() : "";
  if (!provider || !baseUrl || model.virtual === true || provider === "virtual") {
    return false;
  }
  const expected = managed.get(provider);
  if (!expected) return false;
  return baseUrl.replace(/\/+$/, "") === expected.replace(/\/+$/, "");
}

function queryGuardCLI(req: PiGuardReq): PiGuardResp {
  const bin = process.env.EGRESS_GUARD_BIN || "egress-guard";
  const res = spawnSync(bin, ["hook", "pi"], {
    input: JSON.stringify(req),
    encoding: "utf8",
    timeout: 10000,
    maxBuffer: 36 * 1024 * 1024,
  });
  if (res.error || res.status !== 0 || !res.stdout) {
    return transportFailureResp(req.kind, "egress-guard CLI unavailable or errored");
  }
  try {
    return JSON.parse(res.stdout.trim()) as PiGuardResp;
  } catch {
    return transportFailureResp(req.kind, "egress-guard CLI returned invalid JSON");
  }
}

function queryGuardUDS(sockPath: string, req: PiGuardReq): Promise<PiGuardResp> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: PiGuardResp) => {
      if (!settled) {
        settled = true;
        resolve(r);
      }
    };
    const sock = net.createConnection({ path: sockPath });
    sock.setTimeout(10000);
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
          done(JSON.parse(line) as PiGuardResp);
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

async function queryGuard(req: PiGuardReq): Promise<PiGuardResp> {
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
    if (o.content !== undefined) parts.push(extractText(o.content));
    if (o.parts !== undefined) parts.push(extractText(o.parts));
    if (o.tool_calls !== undefined) parts.push(extractText(o.tool_calls));
    if (o.function !== undefined) parts.push(extractText(o.function));
    if (typeof o.arguments === "string") parts.push(o.arguments);
    if (typeof o.input === "string") parts.push(o.input);
    if (parts.length > 0) return parts.filter(Boolean).join("\n");
    try {
      return JSON.stringify(val);
    } catch {
      return "";
    }
  }
  return "";
}

async function sanitizeMessageLike(
  item: any,
  kind: "context" | "request",
  cwd: string | undefined,
  sessionId?: string,
): Promise<{ changed: boolean; value: any }> {
  if (typeof item === "string") {
    if (!item.trim()) return { changed: false, value: item };
    const resp = await queryGuard({ session_id: sessionId || undefined, kind, cwd, text: item });
    if (resp.decision === "sanitize" || resp.decision === "block") {
      return {
        changed: true,
        value: resp.sanitized_text || `[REDACTED BY EGRESS-GUARD: ${resp.reason || "sensitive content"}]`,
      };
    }
    return { changed: false, value: item };
  }
  if (!item || typeof item !== "object") {
    return { changed: false, value: item };
  }
  const txt = extractText(item);
  if (!txt.trim()) return { changed: false, value: item };
  const resp = await queryGuard({ session_id: sessionId || undefined, kind, cwd, text: txt });
  if (resp.decision !== "sanitize" && resp.decision !== "block") {
    return { changed: false, value: item };
  }
  const safeMsg = resp.sanitized_text || `[REDACTED BY EGRESS-GUARD: ${resp.reason || "sensitive content"}]`;
  const next: Record<string, any> = { ...item };
  if ("content" in next) {
    next.content = typeof next.content === "string" ? safeMsg : [{ type: "text", text: safeMsg }];
  }
  if ("parts" in next) {
    next.parts = [{ text: safeMsg }];
  }
  if ("tool_calls" in next) {
    next.tool_calls = [];
  }
  if ("text" in next && typeof next.text === "string") {
    next.text = safeMsg;
  }
  if (!("content" in next) && !("parts" in next) && !("text" in next)) {
    return { changed: true, value: { role: next.role || "user", content: safeMsg } };
  }
  return { changed: true, value: next };
}

async function sanitizeListField(
  arr: any[],
  kind: "context" | "request",
  cwd: string | undefined,
  sessionId?: string,
): Promise<{ changed: boolean; items: any[] }> {
  let changed = false;
  const out: any[] = [];
  for (const el of arr) {
    const res = await sanitizeMessageLike(el, kind, cwd, sessionId);
    if (res.changed) changed = true;
    out.push(res.value);
  }
  return { changed, items: out };
}

export default function (pi: any) {
  const managedLocal = loadManagedLocalEndpoints();
  const groundedSessions = new Set<string>();
  // Synthetic fallback ID when Pi does not expose a native session ID (explicitly tagged
  // with `pid-` so tray/CLI launchers never attempt `pi --session` against it).
  const fallbackSessionId = `pid-${process.pid}`;

  const getSessionId = (ctx: any): string => {
    const sid =
      (typeof ctx?.sessionManager?.getSessionId === "function" && ctx.sessionManager.getSessionId()) ||
      (typeof ctx?.sessionId === "string" && ctx.sessionId) ||
      (typeof ctx?.session?.id === "string" && ctx.session.id) ||
      "";
    return sid || fallbackSessionId;
  };

  const shouldGuard = (ctx: any): boolean =>
    process.env.EGRESS_GUARD_DISABLED !== "1" && !isVerifiedManagedLocalModel(ctx, managedLocal);

  // 1. User prompt before expansion (cloud: block; local: passive taint-check)
  pi.on("input", async (event: any, ctx: any) => {
    if (process.env.EGRESS_GUARD_DISABLED === "1") return { action: "continue" };
    const text = typeof event?.text === "string" ? event.text : "";
    if (!text.trim()) return { action: "continue" };
    const sid = getSessionId(ctx);
    if (!shouldGuard(ctx)) {
      if (!groundedSessions.has(sid)) {
        const tr = await queryGuard({ session_id: sid, kind: "taint_check", cwd: ctx?.cwd, text });
        if (tr.grounded) groundedSessions.add(sid);
      }
      return { action: "continue" };
    }
    const resp = await queryGuard({ session_id: sid, kind: "input", cwd: ctx?.cwd, text });
    if (resp.decision === "block" || resp.decision === "sanitize") {
      ctx?.ui?.notify?.(
        `${resp.reason || "Blocked by egress-guard"} — use local zero-egress \`pi-safe\` for sensitive material.`,
        "error",
      );
      return { action: "handled" };
    }
    if (resp.decision === "warn" && resp.reason) {
      ctx?.ui?.notify?.(`egress-guard: ${resp.reason}`, "warning");
    }
    return { action: "continue" };
  });

  // 2. Tool call arguments (full checks on cloud models; outbound network/search/fetch + grounding even on local models)
  pi.on("tool_call", async (event: any, ctx: any) => {
    if (process.env.EGRESS_GUARD_DISABLED === "1") return undefined;
    const toolName = String(event?.toolName || "");
    const input = (event?.input && typeof event.input === "object" ? event.input : {}) as Record<string, unknown>;
    const sid = getSessionId(ctx);
    if (!shouldGuard(ctx)) {
      const egressKind = classifyLocalPiToolEgress(toolName, input);
      if (egressKind === "none") return undefined;
      const resp = await queryGuard({
        session_id: sid,
        kind: egressKind,
        cwd: ctx?.cwd,
        tool_name: toolName,
        args: input,
        text: egressKind === "shell_egress" ? String(input.command ?? input.cmd ?? "") : undefined,
      });
      if (resp.grounded) groundedSessions.add(sid);
      else if (resp.decision === "allow") groundedSessions.delete(sid);
      if (resp.decision === "block" || resp.decision === "sanitize") {
        return { block: true, reason: resp.reason || "Blocked by egress-guard" };
      }
      return undefined;
    }
    const resp = await queryGuard({
      session_id: sid,
      kind: "tool_call",
      cwd: ctx?.cwd,
      tool_name: toolName,
      args: input,
    });
    if (resp.grounded) groundedSessions.add(sid);
    if (resp.decision === "block" || resp.decision === "sanitize") {
      return { block: true, reason: resp.reason || "Blocked by egress-guard" };
    }
    return undefined;
  });

  // 3. Interactive `!` user bash commands (full checks on cloud models; outbound network egress + grounding even on local models)
  pi.on("user_bash", async (event: any, ctx: any) => {
    if (process.env.EGRESS_GUARD_DISABLED === "1") return undefined;
    const cmd = typeof event?.command === "string" ? event.command : "";
    if (!cmd.trim()) return undefined;
    const sid = getSessionId(ctx);
    const kind = shouldGuard(ctx) ? "user_bash" : "shell_egress";
    const resp = await queryGuard({ session_id: sid, kind, cwd: ctx?.cwd, text: cmd });
    if (resp.grounded) groundedSessions.add(sid);
    else if (resp.decision === "allow") groundedSessions.delete(sid);
    if (resp.decision === "block" || resp.decision === "sanitize") {
      ctx?.ui?.notify?.(resp.reason || "Blocked by egress-guard", "error");
      return {
        result: {
          output: `[egress-guard] ${resp.reason || "Blocked sensitive shell command."}`,
          exitCode: 10,
          cancelled: true,
          truncated: false,
        },
      };
    }
    return undefined;
  });

  // 4. Tool output filtering (cloud: sanitize leaked secrets; local: passive taint-check)
  pi.on("tool_result", async (event: any, ctx: any) => {
    if (process.env.EGRESS_GUARD_DISABLED === "1") return undefined;
    const text = extractText(event?.content);
    const sid = getSessionId(ctx);
    if (!shouldGuard(ctx)) {
      if (!groundedSessions.has(sid) && text.trim()) {
        const tr = await queryGuard({
          session_id: sid,
          kind: "taint_check",
          cwd: ctx?.cwd,
          tool_name: String(event?.toolName || ""),
          text,
        });
        if (tr.grounded) groundedSessions.add(sid);
      }
      return undefined;
    }
    if (!text.trim()) return undefined;
    const resp = await queryGuard({
      session_id: sid,
      kind: "tool_result",
      cwd: ctx?.cwd,
      tool_name: String(event?.toolName || ""),
      text,
    });
    if (resp.decision === "sanitize" || resp.decision === "block") {
      const safeMsg = resp.sanitized_text || `[REDACTED BY EGRESS-GUARD: ${resp.reason || "sensitive output"}]`;
      return {
        content: [{ type: "text", text: safeMsg }],
        isError: true,
      };
    }
    return undefined;
  });

  // 5. Expanded prompts, systemPrompt, & replayed history before cloud turn
  pi.on("context_with_system", async (event: any, ctx: any) => {
    if (!shouldGuard(ctx)) return undefined;
    const sid = getSessionId(ctx);
    let changed = false;
    const patch: Record<string, any> = {};

    if (typeof event?.systemPrompt === "string" && event.systemPrompt.trim()) {
      const sp = await sanitizeMessageLike(event.systemPrompt, "context", ctx?.cwd, sid);
      if (sp.changed) {
        changed = true;
        patch.systemPrompt = sp.value;
      }
    }
    if (Array.isArray(event?.messages)) {
      const res = await sanitizeListField(event.messages, "context", ctx?.cwd, sid);
      if (res.changed) {
        changed = true;
        patch.messages = res.items;
      }
    }
    return changed ? patch : undefined;
  });

  // 6. Final defensive sweep across OpenAI Chat, OpenAI Responses, Anthropic, and Gemini schemas
  pi.on("before_provider_request", async (event: any, ctx: any) => {
    if (!shouldGuard(ctx)) return undefined;
    const sid = getSessionId(ctx);
    const payload = event?.payload;
    if (!payload || typeof payload !== "object") return undefined;

    let changed = false;
    const nextPayload: Record<string, any> = { ...(payload as Record<string, any>) };

    for (const listKey of ["messages", "input", "contents"]) {
      const val = nextPayload[listKey];
      if (Array.isArray(val)) {
        const res = await sanitizeListField(val, "request", ctx?.cwd, sid);
        if (res.changed) {
          changed = true;
          nextPayload[listKey] = res.items;
        }
      } else if (typeof val === "string" && val.trim()) {
        const res = await sanitizeMessageLike(val, "request", ctx?.cwd, sid);
        if (res.changed) {
          changed = true;
          nextPayload[listKey] = res.value;
        }
      }
    }

    for (const strOrObjKey of ["system", "instructions", "systemInstruction"]) {
      const val = nextPayload[strOrObjKey];
      if (val === undefined || val === null) continue;
      if (Array.isArray(val)) {
        const res = await sanitizeListField(val, "request", ctx?.cwd, sid);
        if (res.changed) {
          changed = true;
          nextPayload[strOrObjKey] = res.items;
        }
      } else {
        const res = await sanitizeMessageLike(val, "request", ctx?.cwd, sid);
        if (res.changed) {
          changed = true;
          nextPayload[strOrObjKey] = res.value;
        }
      }
    }

    return changed ? nextPayload : undefined;
  });
}
