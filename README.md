# egress-guard

Lightweight, zero-network local secret and PII egress scanner for Git hooks, cloud coding-agent harnesses (Antigravity, Codex, Pi), and publishing workflows.

## Architecture

- **Single static Go binary** (`egress-guard`, `<5 ms` startup) embedding [Betterleaks v2.0.3](https://github.com/betterleaks/betterleaks) in strict detection-only mode (no validators, no analyzers, no inline allow-signatures, zero outbound HTTP).
- **Hard deterministic rules** for armored private keys (requiring encoded payloads, avoiding regex/doc false positives), sensitive credential files (`.env`, `auth.json`, `service.json`, `swarm.toml`, `~/.ssh/id_*`, `~/.aws/credentials`, `~/.kube/config`, `*.key`/`*.pem`/`*.p12`), DB connection strings with passwords, Luhn-validated payment cards, contextual SSNs, ISO-13616 IBANs, Tailscale/CGNAT addresses, home paths, and owner-only personal canaries (`~/.config/egress-guard/pii-private.toml`, mode `0600`).
- **Git 2.56+ native named hooks** (`pre-commit` over staged index blobs, `commit-msg`, and `pre-push` over full newly reachable commit/tag/blob history with cached GitHub visibility lookup).
- **Cloud coding-agent hooks** covering prompts, tool calls (`mvdan.cc/sh/v3/syntax` POSIX shell AST parser), and tool outputs (`Antigravity`, `Codex`, and `Pi` — including an ephemeral per-sandbox Unix socket mode `serve-uds` so `pii-private.toml` stays outside bubblewrap sandboxes). Cloud Pi sessions fail closed on scanner/transport failure (set `EGRESS_GUARD_FAIL_OPEN=1` for emergency operator recovery).
- **Optional advisory CPU-only GLiNER2-PII prose reviewer** (`python/egress_pii.py`) for deep public document reviews (never touches GPUs, strictly offline, advisory-only with empirically calibrated per-label thresholds).
- **Strict redaction & visible coverage**: never prints raw matched secret values; returns `0` (clean), `10` (blocked), or `20` (incomplete scan / error).

## Threat-Model Boundary

`egress-guard` prevents **accidental disclosure** and **realistic indirect prompt-injection tricks** (credential files, `.env` / shell quoting / brace expansion / command substitution / `/proc/*/environ`, NUL-byte/UTF-16 smuggling, escaped PEM/Ed25519/PGP keys, Tailscale IPv4/IPv6, Git history leaks, and multi-provider Pi payloads). Arbitrary Turing-complete local code execution performing custom cryptographic/steganographic encoding (e.g., custom XOR in an unsandboxed shell) is explicitly out of scope—use OS network isolation (`bwrap --unshare-net`) as the hard boundary for truly confidential work.

## Build & Install

```bash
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

### 2. CLI Scanning

```bash
egress-guard scan --profile public-strict README.md
egress-guard scan --stdin --profile public-strict --strict-paths --format json < post.md
egress-guard scan --profile public-strict --deep docs/article.md
```

### 3. Configuration

- `~/.config/egress-guard/policy.toml` — non-secret policy (see `examples/policy.toml.example`).
- `~/.config/egress-guard/pii-private.toml` (`chmod 600`) — personal emails, phones, addresses, names, and custom canaries (see `examples/pii-private.toml.example`).
- `~/.config/egress-guard/allow.toml` — operator-controlled fingerprinted exceptions managed via `egress-guard allow --repo ... --path ... --rule ... --fingerprint ...`.

## License

MIT
