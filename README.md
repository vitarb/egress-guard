# egress-guard

[![CI](https://github.com/vitarb/egress-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/vitarb/egress-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Offline local accidental-disclosure guard for coding agents, Git hooks, and CLI pipelines.**

Inspects supported coding-agent hooks, Git pushes/commits, and outbound payload surfaces for recognizable credentials, private PII, and sensitive documents before they leave your machine. Ships as one static Go binary (`CGO_ENABLED=0`, ~2 ms clean path guard, zero network during scanning; `pre-push` optionally uses `gh` once per uncached GitHub remote to detect private repos and fails safe to `public-strict` offline).

![egress-guard architecture, live blocks, desktop alert, and Linux tray applet](docs/demo.png)

---

## Install

Requires **Go 1.26+** (optional `poppler-utils` for `pdftotext` PDF scanning).

```bash
go install github.com/vitarb/egress-guard/cmd/egress-guard@latest
egress-guard doctor-check
```

Or build from source:

```bash
git clone https://github.com/vitarb/egress-guard.git
cd egress-guard
CGO_ENABLED=0 go build -trimpath -o ~/.local/bin/egress-guard ./cmd/egress-guard
egress-guard doctor-check
```

---

## Harness & Surface Support

| Surface | Hooks / Mechanism | Key Protections |
|---|---|---|
| **Antigravity** | `PreToolUse`, `PreInvocation` | POSIX shell AST, PDF/archive/image pre-read & `curl` upload guard, two-layer session quarantine |
| **Claude Code** | `UserPromptSubmit`, `PreToolUse`, `PostToolUse` | Prompt blocks, tool/document/image denials, post-tool halt + session quarantine |
| **Codex** | `UserPromptSubmit`, `PreToolUse`, `PostToolUse` | Prompt blocks before rollout, shell/file/image denials, tool-output redaction |
| **OpenCode (v2.6+)** | Native `Plugin.define` (`integrations/opencode/`) | Cloud sessions: full prompt/attachment/tool/output/HTTP guard. Local loopback models: zero friction on local reads/shell, **always** guards `websearch`, `webfetch`, cloud `subagent`, remote MCPs, and outbound network shell commands |
| **Pi** | 6 lifecycle hooks + optional `serve-uds` | Cloud sessions: full outbound payload scrubbing. Local loopback models: zero friction locally, **always** guards `websearch`/`webfetch` and outbound network shell commands |
| **Gemini CLI** | `BeforeAgent`, `BeforeTool`, `AfterTool` | Strict-JSON prompt blocks, shell/file/image denials, post-tool halt |
| **Cursor** | `beforeSubmitPrompt`, `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`, `preToolUse`, `postToolUse` | Prompt/attachment blocks, shell/file/MCP denials, post-tool halt |
| **Windsurf Cascade** | `pre_user_prompt`, `pre_read_code`, `pre_write_code`, `pre_run_command`, `pre_mcp_tool_use` | Exit-code-2 hard blocks with stderr explanations, safe secret-removal edits, observational post-hook alerts |
| **Git 2.56+** | `pre-commit`, `commit-msg`, `pre-push` | Staged blob scan + full reachable history walk (catches commit-then-delete leaks) |
| **CLI / Docs** | `egress-guard scan` | Files, directories, `--stdin`, `--stdin-json`, optional offline CPU GLiNER2 (`--deep`) |

---

## What It Catches

### Content Inspected

| Content | What Gets Inspected |
|---|---|
| **Plain text & code** | Prompts, tool inputs/outputs, source files, logs, JSON, stdin (including UTF-16, NUL-byte, and zero-width Unicode evasion) |
| **File paths** | Credential files, SSH/PGP keys, cloud/DB configs, `.env*`, `/proc/*/environ` (canonical `EvalSymlinks` resolution) |
| **Shell commands** | POSIX shell AST (`mvdan.cc/sh/v3`): concrete sensitive reads, nested `sh -c`/`eval`, pipes to `xargs`, `curl`/`scp` file uploads, substitutions, dotfile/sensitive-dir globs, inline file-read scripts |
| **Images & metadata** | Pure-Go PNG (`tEXt`/`iTXt`/`zTXt`/`eXIf`), JPEG/TIFF/WebP EXIF/GPS/XMP, GIF comments (zero external deps); optional CPU `PP-OCRv6-tiny` OCR + `zxing-cpp` QR/PDF417 barcodes |
| **Archives & Office docs** | ZIP, JAR, TAR, GZIP, `.tar.gz`, DOCX, XLSX, PPTX, ODT, ODS, ODP — member paths, XML text runs (split-run safe), attributes, `.rels` links, and recursively embedded images |
| **PDFs** | Extractable text via local `pdftotext` plus page-aware `pdftoppm` OCR on image-only pages when the optional media helper is installed |
| **Git objects** | Staged files, commit messages, author/committer/tagger identities, pushed ref names, and full reachable history |

### Sensitive Data Detected

| Category | Checks |
|---|---|
| **Credentials & keys** | 250+ Betterleaks v2 detectors, armored RSA/EC/Ed25519/PGP private keys, DB/broker URIs with passwords, 2FA `otpauth://` TOTP/HOTP URIs, Wi-Fi QR credentials |
| **Personal & financial** | Luhn-validated payment cards, contextual US SSNs, checksum-validated IBANs, EXIF GPS coordinates, ICAO-9303 passport MRZs, AAMVA driver's license PDF417 barcodes |
| **Private canaries** | Owner-only `pii-private.toml`: emails, phones, normalized street addresses, names, custom secrets, Unicode whole-word `banned_words` |
| **Wallets & keypairs** | Checksum-verified BIP-39 mnemonics, BIP-32/SLIP-132 extended keys, WIF, Bech32/Base58Check Bitcoin addresses, EVM private keys, Ed25519 keypairs |
| **Infrastructure** | Tailscale DNS/IPv4/IPv6, configured internal hostnames, local home/workstation paths |

Archive & media limits: **16 MiB input/expanded · 4 MiB per archive entry · 256 members · depth 2 · 40M pixels**. Encrypted PDFs, animated/multi-frame caps, or unconfigured media reads inside `sensitive_media_dirs` (`~/Downloads`, `~/Desktop`, `~/Pictures`) report `Incomplete`.  
Diagnostics never echo raw secret bytes. Exit codes: `0` clean, `10` blocked, `20` incomplete scan / error.

---

## Quick Setup

### Git 2.56+ Global Named Hooks

Coexists cleanly with repo-local `core.hooksPath` and worktrees. Add to `~/.gitconfig`:

```ini
[hook "egress-guard-commit"]
    event = pre-commit
    command = egress-guard git-hook pre-commit

[hook "egress-guard-msg"]
    event = commit-msg
    command = egress-guard git-hook commit-msg

[hook "egress-guard-push"]
    event = pre-push
    command = egress-guard git-hook pre-push
```

### Cloud Coding Agents

<details>
<summary><strong>Claude Code</strong> (<code>~/.claude/settings.json</code>)</summary>

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }],
    "PreToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }],
    "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }]
  }
}
```

When `PostToolUse` catches sensitive output, it halts the turn (`continue: false`) and quarantines `session_id` so a later `--resume` cannot flush the retained `tool_result`. Start a fresh session (`/clear`) to continue safely.

</details>

<details>
<summary><strong>Codex</strong> (<code>~/.codex/hooks.json</code>)</summary>

```json
{
  "hooks": {
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "egress-guard hook codex", "timeout": 5 }] }],
    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "egress-guard hook codex", "timeout": 5 }] }],
    "PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "egress-guard hook codex", "timeout": 5 }] }]
  }
}
```

</details>

<details>
<summary><strong>Antigravity</strong> (<code>~/.gemini/config/hooks.json</code>)</summary>

```json
{
  "egress-guard": {
    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "egress-guard hook agy", "timeout": 5 }] }],
    "PreInvocation": [{ "type": "command", "command": "egress-guard hook agy", "timeout": 5 }]
  }
}
```

Because Antigravity retains rejected `USER_INPUT` steps in its trajectory, a blocked prompt automatically quarantines that `conversationId` until you start `/new`.

</details>

<details>
<summary><strong>OpenCode v2.6+</strong> (<code>~/.config/opencode/opencode.json</code>)</summary>

Register the plugin directory in `~/.config/opencode/opencode.json`:

```json
{
  "plugins": [
    { "package": "/path/to/egress-guard/integrations/opencode" }
  ]
}
```

Verified loopback providers (`127.0.0.1` / `localhost` / `[::1]`) bypass LLM-facing checks (`prompt`, local `read`, local `shell`, loopback `http.request`) while **always guarding external-egress tools** (`websearch`, non-loopback `webfetch`, cloud `subagent` delegation, remote non-loopback MCP servers, and outbound `curl`/`wget`/`scp`/`rsync`/`gh`/`nc` shell commands). Cloud sessions and cloud subagents enforce full prompt, tool, shell, output-redaction, and outbound `http.request` checks (fail-closed on scanner/transport errors; `EGRESS_GUARD_FAIL_OPEN=1` overrides transport errors only).

With `taint_on_ingest` enabled, a local tool's path can ground the session only when a read of a protected file returns nonempty content and OpenCode reports `tool_status: "completed"`. Failed reads, empty results, missing status, writes, and metadata queries do not ground by path. The guard still scans returned text, partial output, and errors for sensitive content. Explicit prompt attachments remain protected. Reload the plugin after an upgrade so it reports the tool status.

</details>

<details>
<summary><strong>Pi</strong> (<code>~/.pi/agent/extensions/egress-guard.ts</code>)</summary>

Symlink `integrations/pi/egress-guard.ts` into `~/.pi/agent/extensions/`. Managed local loopback endpoints in `~/.pi/agent/models.json` bypass LLM-facing checks locally while still gating external-egress tools (`websearch`, `webfetch`, and outbound network shell commands); cloud sessions fail closed on scanner/transport errors (`EGRESS_GUARD_FAIL_OPEN=1` overrides transport errors only).

</details>

<details>
<summary><strong>Gemini CLI</strong> (<code>~/.gemini/settings.json</code>)</summary>

```json
{
  "hooks": {
    "BeforeAgent": [{ "hooks": [{ "type": "command", "command": "egress-guard hook gemini", "timeout": 5000 }] }],
    "BeforeTool": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook gemini", "timeout": 5000 }] }],
    "AfterTool": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook gemini", "timeout": 5000 }] }]
  }
}
```

</details>

<details>
<summary><strong>Cursor</strong> (<code>~/.cursor/hooks.json</code>)</summary>

```json
{
  "version": 1,
  "hooks": {
    "beforeSubmitPrompt": [{ "command": "egress-guard hook cursor", "timeout": 5 }],
    "beforeShellExecution": [{ "command": "egress-guard hook cursor", "timeout": 5 }],
    "beforeReadFile": [{ "command": "egress-guard hook cursor", "timeout": 5 }],
    "beforeMCPExecution": [{ "command": "egress-guard hook cursor", "timeout": 5 }],
    "postToolUse": [{ "command": "egress-guard hook cursor", "timeout": 5 }]
  }
}
```

</details>

<details>
<summary><strong>Windsurf Cascade</strong> (<code>~/.codeium/windsurf/hooks.json</code>)</summary>

```json
{
  "hooks": {
    "pre_user_prompt": [{ "command": "egress-guard hook windsurf", "show_output": true }],
    "pre_read_code": [{ "command": "egress-guard hook windsurf", "show_output": true }],
    "pre_write_code": [{ "command": "egress-guard hook windsurf", "show_output": true }],
    "pre_run_command": [{ "command": "egress-guard hook windsurf", "show_output": true }],
    "pre_mcp_tool_use": [{ "command": "egress-guard hook windsurf", "show_output": true }]
  }
}
```

Blocks return exit code `2` with the redacted rule summary on `stderr`.

</details>

### Pictures, QR Codes & Scanned PDFs (Optional Offline CPU Helper)

Pure-Go image metadata inspection (PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`, JPEG/TIFF/WebP EXIF/GPS/XMP) works out of the box with zero extra dependencies. To also enable **offline CPU OCR** (`PP-OCRv6-tiny`, 6.58 MiB ONNX), **QR/PDF417 barcode decoding** (`zxing-cpp`), and **scanned image-only PDF OCR** (Linux x86_64/arm64 or macOS arm64 14+, Python 3.10–3.13):

```bash
egress-guard setup-media
egress-guard doctor-check
```

`setup-media` unpacks the embedded helper, installs CPU binary wheels into `~/.local/share/egress-guard/media-venv`, downloads and SHA-256 verifies the 4 model/dictionary artifacts (or accepts `--model-bundle <local-dir-or-tar>` for air-gapped installs), updates `policy.toml`, and runs 4 independent synthetic fixtures (OCR, QR, clean image, scanned PDF). Runtime inference is 100% offline. For `~150 ms` warm latency (~210 MiB RSS, zero VRAM), run the optional persistent UDS daemon ([systemd example](examples/egress-guard-media.service.example)).

### CLI Scanning

```bash
egress-guard scan --profile public-strict README.md
egress-guard scan --profile cloud-session ~/Downloads/screenshot.png
egress-guard scan --profile public-strict --media ./docs/
egress-guard scan --stdin --profile public-strict --strict-paths --format json < post.md
egress-guard scan --profile public-strict --deep docs/article.md
```

---

## Configuration & Overrides

Config files live under `~/.config/egress-guard/` (all optional; safe defaults work out of the box):

| File | Purpose |
|---|---|
| `policy.toml` | Hostnames, `allowed_infra_paths`, `banned_words` (cloud/public), `block_crypto_addresses` ([example](examples/policy.toml.example)) |
| `pii-private.toml` (`chmod 600`) | Owner-only emails, phones, addresses, names, `custom_secrets`, `banned_words` ([example](examples/pii-private.toml.example)) |
| `allow.toml` | Fingerprinted false-positive exceptions via `egress-guard allow --repo ... --path ... --rule ... --fingerprint ...` |

**Operator recovery & single-session bypass:**
- Launch any harness without egress hooks for one session: `EGRESS_GUARD_DISABLED=1 agy` (works across all supported harnesses; intentionally ignored by Git hooks — use `--no-verify` for manual Git overrides).
- Pause or disable all coding-agent hooks temporarily via CLI (`egress-guard pause [--for 15m|1h]`, `egress-guard resume`) or directly from the Linux tray applet. Git hooks remain active. Agents can check `egress-guard pause --status` with optional `--json`. Only the operator can pause or resume enforcement.
- Narrow overrides: `EGRESS_GUARD_NO_PRIVATE=1` skips `pii-private.toml` only.
- **Session locks & egress circuit-breaker (`egress-guard unlock`):**
  - **Quarantined** (Antigravity / Claude Code): locks the next cloud turn when unsent transcript history still holds a blocked prompt or leaked output (start `/new` or `/clear`).
  - **Grounded** (`taint_on_ingest = true`, `ground_on_tripwire = true`) sessions can continue using local tools. The guard restricts outbound network tools after a local session ingests sensitive data or an outbound operation attempts to send it.
  - Inspect or clear either lock in one command: `egress-guard unlock` (or `--json`), `egress-guard unlock [--harness NAME] [--mode quarantined|grounded] <session-id>`, or `egress-guard unlock --all`.
- Inspect recent blocks with `egress-guard events [-n 20] [--verbose] [--json] [--clear]`. Blocked user prompts are logged as silent `audit_only` entries (no desktop toast, no retry-escalation increment, and no red tray alert). Confirmation prompts stay in the harness and do not count toward retry alerts.
- Investigate any recorded incident or locked session in a fresh, read-only interactive agent chat via `egress-guard investigate [--latest | --event-id ID | --session-id ID] [--harness NAME] [--model MODEL] [--print-prompt | --print-diagnostic | --print-argv | --probe]`. Configure defaults in `policy.toml` (`investigate_harness`, `investigate_model`, `investigate_workdir`, `investigate_command`).

### Desktop Notifications & Linux System Tray (Optional)

- **Desktop notifications & retry-loop alerts:** Autonomous tool denials (`PreToolUse`/`PostToolUse`/OpenCode/Pi) and Git hook blocks fire non-blocking, strictly sanitized desktop alerts (`notify-send` on Linux, `osascript` on macOS, or custom `notify_command` receiving sanitized JSON with `window_id` for click-to-focus WM bridges). Never echoes raw secrets, commands, or full paths, suppresses duplicates with a 30s cooldown, escalates to **`critical`** urgency on 3+ blocks in the same workspace within 5 minutes, and stays silent in SSH/CI (`notify = "off"` or `EGRESS_GUARD_NO_NOTIFY=1` disables).
- **Portable Linux system tray applet** ([egress-guard-tray.py](integrations/tray/egress-guard-tray.py), [systemd example](examples/egress-guard-tray.service.example)):
  - 4-state shield icon (**Armed** / **Paused** / **Locked** / **Recent Alert**), auto-selecting GTK3 `StatusIcon` (X11/i3bar/XFCE/Polybar) or `AyatanaAppIndicator3` (Wayland/GNOME/KDE/Waybar).
  - **Pause Protection** for 15 minutes, 1 hour, or until you choose **Resume Protection**. Git hooks stay active. **Quit Applet** closes only the tray UI.
  - **Locked Sessions** shows up to three sessions, with quarantined sessions first. Open a row to see the full reason, jump to the session, investigate it, or clear its lock. Additional locks appear in **More Locked Sessions**.
  - **Recent Blocks** shows up to four groups with the harness, workspace, reason, repeat count, and age. Open a row to investigate or copy a diagnostic summary. Empty sections stay hidden.
  - **Investigate with** lets you choose an installed agent for a locked session or recent block. The default appears first. Choosing another agent applies only to that investigation. For grouped blocks, the investigation uses the latest event in the group.
  - **Clear All Alerts** appears below recent blocks and clears the full event history. Session locks stay in place. **More** contains **Refresh** and **Quit Applet**.

---

## Threat Model

`egress-guard` is a local accidental-disclosure prevention tool. It inspects supported agent, Git, and outbound data surfaces for recognizable sensitive content and concrete protected resources.

Its design prioritizes effective protection with low friction for ordinary development work. An agent with unrestricted shell access cannot be contained by enumerating shell commands, language APIs, or possible ways to access process state.

### Enforcement principles

- Block recognized secrets, configured private canaries, and high-confidence sensitive data at supported inspection boundaries.
- Protect concrete credential files, private key material, and operator-controlled guard state.
- Inspect explicit document reads, attachments, uploads, and outbound payloads using bounded resource budgets.
- Quarantine retained sensitive history in Antigravity and Claude Code. Ground external tools only for confirmed sensitive ingestion (such as a completed nonempty read of a protected file) or a disclosure attempt tied to a specific outbound operation. Denying a local read in the same shell command as an unrelated network request does not ground the session.
- Treat a password-like function argument without corroborating evidence as ambiguous. Allow it in local commands and edits. Withhold it from cloud prompts, attachments, tool results and outbound requests (`policy.ambiguous`). Ambiguity alone never grounds a session. Git and CLI scans remain strict.
- Keep ordinary local discovery, configuration, debugging, and build operations usable (including standalone CLI version/help checks, pure Python network import/version introspection, `git check-ignore`, and literal `Path(...).exists()` checks).
- Report unresolved broad shell wildcards as incomplete inspection (`shell.glob_unresolved`). The harness may ask for confirmation or deny the operation. Incomplete inspection alone never grounds the session.

### Deliberately excluded heuristics

Environment-variable access is permitted. This includes environment listing (`env`, `printenv`, `export`, `declare`, `typeset`, `set`), variable reads and writes, shell declarations, and language environment APIs (`os.environ`, `process.env`). Do not add command-name blocks, variable-name allowlists, or source-code substring checks for these operations.

Concrete protected files such as `/proc/*/environ` and `.env*` remain subject to file policy. Recognized sensitive values remain subject to content inspection wherever the harness exposes them.

Do not block an operation solely because it mentions a configuration directory (e.g., `ls ~/.config/...`), matches a hypothetical sensitive filename on an empty local glob, imports a network library, or passes a file argument to a general-purpose interpreter.

### Requirements for new blocking rules

Every new blocking rule must identify:

1. The concrete disclosure or protected resource it addresses.
2. The inspection boundary where enforcement is effective.
3. A realistic disclosure fixture that the rule prevents.
4. Representative benign workflows that remain permitted.
5. The behavior when inspection is unavailable or incomplete.

Reject rules whose main effect is to interrupt ordinary workflows without materially reducing accidental disclosure.

### Limitations

Hook capabilities vary between harnesses. Some cannot intercept tool results before they enter model context. Unrecognized sensitive values and arbitrary behavior inside an unrestricted shell remain outside the guarantees of static inspection.

Use environment isolation, least-privilege credentials, and enforced network isolation (`bwrap --unshare-net`) when stronger containment is required.

## Testing

```bash
go test -race -v ./...
./scripts/redteam_harness.py   # zero-egress bwrap integration suite (requires bubblewrap + node)
```

## License

MIT
