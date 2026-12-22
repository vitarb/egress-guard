# egress-guard

Lightweight, zero-network local secret and PII egress scanner for Git hooks, cloud coding agents (Antigravity, Claude Code, Codex, Pi), and publishing pipelines.

Runs as a single static Go binary (`CGO_ENABLED=0`, ~2 ms path guard, zero outbound HTTP) with a POSIX shell AST parser, full reachable Git history scanning, fail-closed cloud-agent hooks, and an optional offline CPU-only GLiNER2 prose reviewer.

## Features

- **Detection-only Betterleaks v2.0.3 Go SDK:** Embeds 250+ credential detectors with BPE token efficiency filtering and recursive base64/URL decoding (depth 2). No validators or analyzers are instantiated, so zero network calls can occur even if `BETTERLEAKS_VALIDATE=1` is inherited.
- **Hard deterministic rules:** Armored RSA/EC/Ed25519/PKCS#8/PGP private key blocks (multiline, single-line, and JSON `\n`-escaped), database/broker URIs with passwords (including `@` in passwords), Luhn-validated payment cards, contextual US SSNs, ISO-13616 IBANs, Tailscale DNS/IPv4/IPv6 (`*.ts.net`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`), NUL-byte/UTF-16 smuggling, Unicode whole-word `banned_words` (`pii-private.toml` across all profiles; `policy.toml` in cloud/public profiles), and protected credential/wallet files (`.env`, `.envrc`, `~/.ssh/id_*`, `~/.aws/*`, `~/.kube/config`, `~/.docker/config.json`, `~/.git-credentials`, `.netrc`, `.rclone.conf`, `.s3cfg`, `wallet.dat`, `~/.ethereum/keystore/*`, `~/.config/solana/id.json`, `*.key`/`*.pem`/`*.p12`/`*.keystore`, `/proc/*/environ`).
- **Financial & wallet key detectors:** Pure-Go structural + checksum validators for BIP-32/SLIP-132 extended private/public keys (`xprv`/`xpub`/`yprv`/`ypub`/`zprv`/`zpub`), Bitcoin WIF keys, Bech32/Bech32m (`bc1q`/`bc1p`) and Base58Check (`1...`/`3...`) addresses (`block_crypto_addresses = true` default in cloud/public, warn in private Git), SHA-256 checksum-verified BIP-39 English seed phrases (gzip-compressed embedded wordlist), mathematically verified `crypto/ed25519` 64-byte JSON keypairs, and tight-context 64-hex private keys.
- **Bounded container & document scanning:** Pure-Go stdlib in-memory inspection of ZIP, Office XML (`DOCX`/`XLSX`/`PPTX`/`ODT` with logical paragraph/cell run reconstruction via `encoding/xml`), GZIP, and `.tar.gz`/`.tar` archives under a single cumulative budget (`256` members, `4 MiB`/entry, `16 MiB` expanded, depth `2`), plus optional `pdftotext` extraction for PDFs (`2.5s` timeout, honest `Incomplete` reporting on encrypted/image-only PDFs or missing `pdftotext`). Enforced across `scan`, Git hooks (preserving inner `archive::member` findings), and `PreToolUse` document reads (`read_file`, `Read`, `pdftotext`, `unzip`, `zcat`, `tar`).
- **POSIX shell AST inspection (`mvdan.cc/sh/v3/syntax`):** Catches `cat .env`, `cat .e''nv`, `cat .en?`, `cat $(echo .env)`, `cat .e{n,}v`, `env`/`printenv`/`export -p`/`declare -p`, and `python3 -c "open('.env')"` without false-positiving on heredocs, commit messages, or URLs.
- **Git 2.56+ native named hooks:** Coexists cleanly with repo-local `core.hooksPath` and worktrees. `pre-commit` scans staged index blobs directly; `pre-push` walks full newly reachable commit, tag, branch-name, and blob history (catching secrets committed then deleted) and caches GitHub remote visibility via `gh repo view` (failing safe to `public-strict`).
- **Cloud coding-agent hooks:** Built-in adapters for Antigravity (`PreToolUse`, `PreInvocation` + conversation quarantine), Claude Code (`UserPromptSubmit`, `PreToolUse`, `PostToolUse` + post-tool session quarantine), Codex (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`), and Pi (`integrations/pi/egress-guard.ts` across all 6 lifecycle hooks + OpenAI/Responses/Anthropic/Gemini payloads + ephemeral `serve-uds` socket isolation for bubblewrap sandboxes). Cloud Pi sessions fail closed on scanner/transport errors (`EGRESS_GUARD_FAIL_OPEN=1` provides an explicit emergency override).
- **Optional offline CPU-only GLiNER2 prose reviewer (`python/egress_pii.py`):** Runs strictly on CPU (`CUDA_VISIBLE_DEVICES=""`) in advisory mode for `--deep` public document reviews using empirically calibrated per-label thresholds.
- **Strict redaction & visible coverage:** Never prints raw matched secret values; exits `0` (clean), `10` (blocked), or `20` (incomplete scan / error).

## Threat-Model Boundary

`egress-guard` prevents **accidental disclosure** and **realistic indirect prompt-injection tricks**. Arbitrary Turing-complete local code execution performing custom cryptographic/steganographic encoding (e.g., custom XOR in an unsandboxed shell) is explicitly out of scope—use OS network isolation (`bwrap --unshare-net`) as the hard boundary for confidential work.

## Build & Install

Requires Go 1.26+.

```bash
git clone https://github.com/vitarb/egress-guard.git
cd egress-guard
CGO_ENABLED=0 go build -trimpath -o ~/.local/bin/egress-guard ./cmd/egress-guard
egress-guard doctor-check
```

## Quick Setup

### 1. Git 2.56+ Named Hooks (Coexists with Repo-Local `core.hooksPath`)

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

### 2. Cloud Coding Agents

- **Antigravity (`~/.gemini/config/hooks.json`):** Wire `PreToolUse` (`matcher: "*"`) and `PreInvocation` to `egress-guard hook agy`. Because Antigravity retains rejected `USER_INPUT` steps in its trajectory after `PreInvocation` terminates a turn, `egress-guard` automatically quarantines a conversation once a prompt is blocked (backed by both a persistent quarantine marker and unsent-transcript inspection) so later clean messages cannot flush earlier blocked prompts to the cloud. Start a fresh session (`/new`) to continue safely, or run `egress-guard unquarantine [--list | --all | <session-id>]` manually if needed.
- **Claude Code (`~/.claude/settings.json`):** Wire `UserPromptSubmit`, `PreToolUse` (`matcher: ".*"`), and `PostToolUse` (`matcher: ".*"`) to `egress-guard hook claude`:
  ```json
  {
    "hooks": {
      "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }],
      "PreToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }],
      "PostToolUse": [{ "matcher": ".*", "hooks": [{ "type": "command", "command": "egress-guard hook claude", "timeout": 5 }] }]
    }
  }
  ```
  When `PostToolUse` detects a secret/PII in a tool result, it returns `continue: false` to halt the turn before the cloud API call **and** quarantines the `session_id` (plus inspects unsent `tool_result` blocks in `transcript_path`) so resuming or sending a later clean message cannot flush the retained secret tool output. Start a fresh session (`/clear` or new `claude` session) to continue safely.
- **Codex (`~/.codex/hooks.json`):** Wire `UserPromptSubmit`, `PreToolUse` (`matcher: "*"`), and `PostToolUse` (`matcher: "*"`) to `egress-guard hook codex`.
- **Pi (`~/.pi/agent/extensions/egress-guard.ts`):** Symlink `integrations/pi/egress-guard.ts`; managed local loopback endpoints in `~/.pi/agent/models.json` bypass cloud gating automatically.

#### Operator Emergency Override (Harness Sessions)

- To run a single interactive harness session without `egress-guard` hooks (for example during testing or recovery), launch the harness with `EGRESS_GUARD_DISABLED=1`:
  ```bash
  EGRESS_GUARD_DISABLED=1 agy
  EGRESS_GUARD_DISABLED=1 claude
  EGRESS_GUARD_DISABLED=1 codex
  EGRESS_GUARD_DISABLED=1 pi
  ```
- `EGRESS_GUARD_DISABLED=1` applies only to harness hooks (`agy`, `claude`, `codex`, `pi`), where it is inherited from the parent terminal environment and cannot be set by the agent. Git hooks intentionally ignore `EGRESS_GUARD_DISABLED=1` (use `git commit --no-verify` / `git push --no-verify` for manual Git overrides).
- Additional narrow overrides: `EGRESS_GUARD_NO_PRIVATE=1` skips `pii-private.toml` only; `EGRESS_GUARD_FAIL_OPEN=1` makes Pi fail open only on scanner/UDS transport errors.

### 3. CLI Scanning

```bash
egress-guard scan --profile public-strict README.md
egress-guard scan --stdin --profile public-strict --strict-paths --format json < post.md
egress-guard scan --profile public-strict --deep docs/article.md
```

### 4. Configuration

- `~/.config/egress-guard/policy.toml` — non-secret policy (see `examples/policy.toml.example`).
- `~/.config/egress-guard/pii-private.toml` (`chmod 600`) — personal emails, phones, addresses, advisory names, and custom canaries (see `examples/pii-private.toml.example`).
- `~/.config/egress-guard/allow.toml` — operator-controlled fingerprinted exceptions managed via `egress-guard allow --repo ... --path ... --rule ... --fingerprint ...`.

## Testing & Adversarial Suite

```bash
go test -race -v ./...
# Zero-egress bwrap adversarial harness (requires bubblewrap + node)
./scripts/redteam_harness.py
```

## License

MIT
