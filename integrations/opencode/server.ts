/**
 * egress-guard OpenCode v2.6+ server plugin.
 *
 * Protects cloud model sessions (including cloud subagents spawned inside a
 * local-default OpenCode workspace) against accidental disclosure of credentials,
 * protected files, sensitive documents/images, and operator-configured PII across:
 *   - session.prompt       (user prompt text + attached files before staging)
 *   - tool.execute.before  (protected paths, shell AST, PDF/archive/image pre-read)
 *   - tool.execute.after   (redacts leaked secrets in completed outputs & error messages)
 *   - shell.create.before  (direct shell invocations when cloud sessions are active)
 *   - session.http.request (final defensive sweep over outbound non-loopback HTTP bodies)
 *
 * Local model behavior:
 *   - Verified loopback providers (127.0.0.1 / localhost / [::1]) in opencode.json and
 *     loopback outbound URLs bypass cloud gating automatically for zero local friction.
 *   - Set EGRESS_GUARD_FORCE_CLOUD=1 to enforce gating even on loopback endpoints (testing).
 *   - Set EGRESS_GUARD_DISABLED=1 to disable hooks for one OpenCode session.
 *   - Cloud scanner/transport failures fail CLOSED unless EGRESS_GUARD_FAIL_OPEN=1.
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
  kind: "prompt" | "tool_before" | "tool_after" | "shell_before" | "http_request";
  cwd?: string;
  tool_name?: string;
  args?: Record<string, unknown>;
  text?: string;
}

interface GuardResp {
  decision: "allow" | "block" | "sanitize" | "warn";
  reason?: string;
  sanitized_text?: string;
}

interface OpenCodeLocalConfig {
  localProviders: Map<string, string>;
  defaultProviderID: string;
  defaultIsLocal: boolean;
}

const LOOPBACK_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;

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

export function loadLocalOpenCodeConfig(configPath = resolveOpenCodeConfigPath()): OpenCodeLocalConfig {
  const localProviders = new Map<string, string>();
  let defaultProviderID = "";
  try {
    if (!fs.existsSync(configPath)) {
      return { localProviders, defaultProviderID, defaultIsLocal: false };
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
    if (typeof raw?.model === "string" && raw.model.includes("/")) {
      defaultProviderID = raw.model.split("/")[0].trim();
    }
  } catch {
    // Fail closed (treat as cloud) if opencode.json cannot be parsed.
  }
  return {
    localProviders,
    defaultProviderID,
    defaultIsLocal: defaultProviderID !== "" && localProviders.has(defaultProviderID),
  };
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

    // 2. Inspect user prompts and attached files before staging.
    const regPrompt = await ctx.session.hook("prompt", async (event: any) => {
      if (isDisabled()) return;
      if (await resolveSessionIsLocal(event?.sessionID)) return;
      const text = typeof event?.prompt?.text === "string" ? event.prompt.text : "";
      const files = extractPromptFiles(event?.prompt?.files);
      if (!text.trim() && files.length === 0) return;

      const resp = await queryGuard({
        harness: "opencode",
        kind: "prompt",
        cwd: workdir,
        text,
        args: files.length > 0 ? { files } : undefined,
      });
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard");
      }
    });

    // 3. Inspect tool calls (file paths, shell AST, PDF/archive/image pre-read, written secrets).
    const regToolBefore = await ctx.tool.hook("execute.before", async (event: any) => {
      if (isDisabled()) return;
      if (await resolveSessionIsLocal(event?.sessionID)) return;
      const resp = await queryGuard({
        harness: "opencode",
        kind: "tool_before",
        cwd: workdir,
        tool_name: String(event?.tool || ""),
        args: (event?.input && typeof event.input === "object" ? event.input : {}) as Record<string, unknown>,
      });
      if (resp.decision === "block" || resp.decision === "sanitize") {
        throw new Error(resp.reason || "Blocked by egress-guard");
      }
    });

    // 4. Redact secrets/PII in tool outputs and tool errors before cloud model context sees them.
    const regToolAfter = await ctx.tool.hook("execute.after", async (event: any) => {
      if (isDisabled()) return;
      if (await resolveSessionIsLocal(event?.sessionID)) return;

      if (event?.status === "completed" && event?.result) {
        const combined = [extractText(event.result.output), extractText(event.result.content)]
          .filter(Boolean)
          .join("\n");
        if (!combined.trim()) return;
        const resp = await queryGuard({
          harness: "opencode",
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

    // 5. Inspect direct shell creation when cloud sessions are active or default model is cloud.
    const regShellBefore = await ctx.shell.hook("create.before", async (event: any) => {
      if (isDisabled()) return;
      if (!isForceCloud() && activeCloudSessions.size === 0 && cfg.defaultIsLocal) return;
      const cmd = typeof event?.command === "string" ? event.command : "";
      if (!cmd.trim()) return;
      const resp = await queryGuard({
        harness: "opencode",
        kind: "shell_before",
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

      const resp = await queryGuard({
        harness: "opencode",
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
