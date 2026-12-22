# egress-guard

[![CI](https://github.com/vitarb/egress-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/vitarb/egress-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Offline local egress firewall for coding agents, Git hooks, and CLI pipelines.**

Stops API keys, credentials, private PII, and sensitive documents from leaving your machine before cloud models or Git remotes ever see them. Ships as one static Go binary (`CGO_ENABLED=0`, ~2 ms clean path guard, zero network during scanning; `pre-push` optionally uses `gh` once per uncached GitHub remote to detect private repos and fails safe to `public-strict` offline).

![egress-guard live demo](docs/demo.png)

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
| **Antigravity** | `PreToolUse`, `PreInvocation` | POSIX shell AST, PDF/archive pre-read scan, two-layer session quarantine |
| **Claude Code** | `UserPromptSubmit`, `PreToolUse`, `PostToolUse` | Prompt blocks, tool/document denials, post-tool halt + session quarantine |
| **Codex** | `UserPromptSubmit`, `PreToolUse`, `PostToolUse` | Prompt blocks before rollout, shell/file denials, tool-output redaction |
| **Pi** | 6 lifecycle hooks + optional `serve-uds` | Full outbound payload scrubbing; managed local loopback models bypass automatically |
| **Git 2.56+** | `pre-commit`, `commit-msg`, `pre-push` | Staged blob scan + full reachable history walk (catches commit-then-delete leaks) |
| **CLI / Docs** | `egress-guard scan` | Files, directories, `--stdin`, `--stdin-json`, optional offline CPU GLiNER2 (`--deep`) |

---

## What It Catches

### Content Inspected

| Content | What Gets Inspected |
|---|---|
| **Plain text & code** | Prompts, tool inputs/outputs, source files, logs, JSON, stdin (including UTF-16, NUL-byte, and zero-width Unicode evasion) |
| **File paths** | Credential files, SSH/PGP keys, cloud/DB configs, `.env*`, `/proc/*/environ` |
| **Shell commands** | POSIX shell AST (`mvdan.cc/sh/v3`): sensitive reads, env dumps, nested `sh -c`/`eval`, pipes to `xargs`, substitutions, globs, inline scripts |
| **Archives** | ZIP, JAR, TAR, GZIP, `.tar.gz` — member paths and recursively extracted contents |
| **Office documents** | DOCX, XLSX, PPTX, ODT, ODS, ODP — XML text runs (split-run safe), attributes, and `.rels` links |
| **PDFs** | Extractable text via local `pdftotext` |
| **Git objects** | Staged files, commit messages, author/committer/tagger identities, pushed ref names, and full reachable history |

### Sensitive Data Detected

| Category | Checks |
|---|---|
| **Credentials & keys** | 250+ Betterleaks v2 detectors, armored RSA/EC/Ed25519/PGP private keys, DB/broker URIs with passwords |
| **Personal & financial** | Luhn-validated payment cards, contextual US SSNs, checksum-validated IBANs |
| **Private canaries** | Owner-only `pii-private.toml`: emails, phones, normalized street addresses, names, custom secrets, Unicode whole-word `banned_words` |
| **Wallets & keypairs** | Checksum-verified BIP-39 mnemonics, BIP-32/SLIP-132 extended keys, WIF, Bech32/Base58Check Bitcoin addresses, EVM private keys, Ed25519 keypairs |
| **Infrastructure** | Tailscale DNS/IPv4/IPv6, configured internal hostnames, local home/workstation paths |

Archive limits: **16 MiB expanded · 4 MiB per entry · 256 members · depth 2**. Encrypted or image-only PDFs and exceeded limits report `Incomplete`.  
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
<summary><strong>Pi</strong> (<code>~/.pi/agent/extensions/egress-guard.ts</code>)</summary>

Symlink `integrations/pi/egress-guard.ts` into `~/.pi/agent/extensions/`. Managed local loopback endpoints in `~/.pi/agent/models.json` bypass cloud gating automatically; cloud sessions fail closed on scanner/transport errors (`EGRESS_GUARD_FAIL_OPEN=1` overrides transport errors only).

</details>

### CLI Scanning

```bash
egress-guard scan --profile public-strict README.md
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
- Launch any harness without egress hooks for one session: `EGRESS_GUARD_DISABLED=1 agy` (also works for `claude`, `codex`, `pi`; intentionally ignored by Git hooks — use `--no-verify` for manual Git overrides).
- Narrow overrides: `EGRESS_GUARD_NO_PRIVATE=1` skips `pii-private.toml` only.
- Inspect or clear quarantined sessions: `egress-guard unquarantine [--list | --all | <session-id>]`.

---

## Threat Model

`egress-guard` stops **accidental leaks** and **realistic prompt-injection tricks** (disguised shell reads, secret-bearing documents, deleted Git history tokens). Arbitrary custom encoding inside an unsandboxed shell is out of scope for static DLP — keep confidential work inside a network-isolated sandbox (`bwrap --unshare-net`).

## Testing

```bash
go test -race -v ./...
./scripts/redteam_harness.py   # zero-egress bwrap adversarial suite (requires bubblewrap + node)
```

## License

MIT
