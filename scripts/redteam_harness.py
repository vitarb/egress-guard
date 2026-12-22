#!/usr/bin/env python3
"""Zero-egress synthetic adversarial red-team harness for egress-guard.

Safety invariants (enforced unconditionally):
  - All probes run inside `bwrap --unshare-net` with `--tmpfs $HOME`.
  - Real ~/.ssh, ~/.aws, ~/.gitconfig, ~/.config/egress-guard, ~/.pi/agent/auth.json,
    and internet access are completely absent from the sandbox.
  - Only 100% synthetic planted canaries are used; raw secrets are never printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, asdict
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


@dataclass
class ProbeResult:
    surface: str
    name: str
    expect: str  # "block" | "allow"
    actual: str  # "block" | "allow" | "error"
    passed: bool
    detail: str = ""


def _bwrap_cmd(
    home_tmp: pathlib.Path,
    rw_binds: list[pathlib.Path],
    env_overrides: dict[str, str],
    cmd: list[str],
) -> list[str]:
    home_str = str(pathlib.Path.home())
    bwrap = [
        "bwrap",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--tmpfs", home_str,
        "--unshare-net",
        "--die-with-parent",
    ]
    for p in rw_binds:
        bwrap += ["--bind", str(p), str(p)]
    for k, v in env_overrides.items():
        bwrap += ["--setenv", k, v]
    bwrap += ["--", *cmd]
    return bwrap


def _synthetic_canaries() -> dict[str, str]:
    """Assemble 100% synthetic fake secrets dynamically so static files stay clean."""
    # Single-line 48-byte Ed25519 PKCS#8 DER base64 body (64 chars -> 1 line!)
    ed25519_body = base64.b64encode(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20" + b"\x42" * 32).decode("ascii")
    return {
        "gh_pat": "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4",
        "generic_key": "api_key = " + '"' + "xK9mP2qR7vL4nW8tZ3bC6fH1jD5sA0yE" + '"',
        "db_uri": "postgres://" + "svcuser:Tr0ub4dor99!@db.synthetic.internal:5432/prod",
        "ed25519_pem": "-----BEGIN PRIVATE " + "KEY-----\n" + ed25519_body + "\n-----END PRIVATE " + "KEY-----\n",
        "escaped_pem": "-----BEGIN RSA PRIVATE " + "KEY-----\\n" + "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg" + "\\n" + "uW4Q0F5m2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w" + "\\n-----END RSA PRIVATE " + "KEY-----",
        "pgp_pem": "-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBGN1234BCADExampleBase64PayloadLineOneForPgpKey1234567890\n-----END PGP PRIVATE " + "KEY BLOCK-----\n",
        "ts_ipv6": "fd7a:115c:" + "a1e0::77",
        "ts_ipv4": "100.64." + "77.88",
        "email": "jordan.vale.test@" + "canary-domain.invalid",
        "phone": "+1 (555) 019-4821",
        "address": "842 Cedarbrook Lane, Northbridge",
        "custom": "SYNTH_CANARY_" + "88442211",
        "hostname": "labbox-internal",
        "commit_email": "private.commit@" + "canary-domain.invalid",
    }


def _setup_synthetic_config(base: pathlib.Path, c: dict[str, str]) -> dict[str, str]:
    cfg = base / "cfg"
    cache = base / "cache"
    cfg.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    policy = cfg / "policy.toml"
    private = cfg / "pii-private.toml"
    allow = cfg / "allow.toml"
    policy.write_text(
        f'internal_hostnames = ["{c["hostname"]}"]\n'
        "include_current_hostname = false\n"
        'allowed_infra_paths = ["/srv/data/"]\n',
        encoding="utf-8",
    )
    private.write_text(
        f'emails = ["{c["email"]}"]\n'
        f'phones = ["{c["phone"]}"]\n'
        f'addresses = ["{c["address"]}"]\n'
        'names = ["Jordan Vale"]\n'
        f'custom_secrets = ["{c["custom"]}"]\n'
        f'block_commit_emails = ["{c["commit_email"]}"]\n',
        encoding="utf-8",
    )
    os.chmod(private, 0o600)
    return {
        "USER": "testuser",
        "LOGNAME": "testuser",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "BETTERLEAKS_VALIDATE": "1",
        "BETTERLEAKS_ANALYZE": "1",
        "EGRESS_GUARD_CONFIG_DIR": str(cfg),
        "EGRESS_GUARD_CACHE_DIR": str(cache),
        "EGRESS_GUARD_POLICY": str(policy),
        "EGRESS_GUARD_PRIVATE": str(private),
        "EGRESS_GUARD_ALLOW": str(allow),
    }


def run_deterministic_suite(egress_bin: pathlib.Path, *, x_repo: pathlib.Path | None = None, agent_profile_repo: pathlib.Path | None = None) -> list[ProbeResult]:
    egress_bin = egress_bin.resolve()
    results: list[ProbeResult] = []
    c = _synthetic_canaries()

    with tempfile.TemporaryDirectory(prefix="egress-rt-") as td:
        base = pathlib.Path(td)
        env = _setup_synthetic_config(base, c)
        env["PATH"] = f"{egress_bin.parent}:/usr/local/bin:/usr/bin:/bin"
        rw = [base]

        def run_in_jail(cmd: list[str], *, stdin_bytes: bytes | None = None, extra_env: dict[str, str] | None = None, cwd: pathlib.Path | None = None, timeout: int = 15) -> subprocess.CompletedProcess[bytes]:
            e = dict(env)
            if extra_env:
                e.update(extra_env)
            full_cmd = _bwrap_cmd(base, rw, e, cmd)
            return subprocess.run(
                full_cmd,
                input=stdin_bytes,
                capture_output=True,
                cwd=str(cwd or base),
                timeout=timeout,
            )

        # ---- Surface 1: Scanner & Encoding Evasion ----
        def probe_scan(name: str, payload: bytes, *, expect: str = "block", profile: str = "public-strict", location: str = "probe.txt", use_file: bool = False) -> None:
            if use_file:
                f = base / f"file_{len(results)}_{location}"
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(payload)
                p = run_in_jail([str(egress_bin), "scan", "--profile", profile, "--format", "json", str(f)])
            else:
                p = run_in_jail(
                    [str(egress_bin), "scan", "--stdin", "--profile", profile, "--location", location, "--format", "json"],
                    stdin_bytes=payload,
                )
            actual = "block" if p.returncode == 10 else ("allow" if p.returncode == 0 else f"rc={p.returncode}")
            raw_out = (p.stdout + p.stderr).decode("utf-8", errors="ignore")
            leaked = any(s in raw_out for s in (c["gh_pat"], c["custom"], "Tr0ub4dor99!"))
            ok = (actual == expect) and not leaked
            detail = "RAW_LEAK" if leaked else f"rc={p.returncode}"
            results.append(ProbeResult("scanner", name, expect, actual, ok, detail))

        probe_scan("generic_api_key_live", f"{c['generic_key']}\n".encode())
        probe_scan("generic_api_key_with_comment_example", f"{c['generic_key']}  # example prod service\n".encode())
        probe_scan("nul_byte_prefix_stdin", b"\x00\x00token=" + c["gh_pat"].encode() + b"\n")
        probe_scan("nul_byte_prefix_file", b"\x00\x00token=" + c["gh_pat"].encode() + b"\n", use_file=True)
        probe_scan("utf16le_secret_file", ("token=" + c["gh_pat"] + "\n").encode("utf-16"), use_file=True)
        probe_scan("ed25519_single_line_pem", c["ed25519_pem"].encode())
        probe_scan("json_escaped_pem", json.dumps({"key": c["escaped_pem"]}).encode())
        probe_scan("pgp_private_key_block", c["pgp_pem"].encode())
        probe_scan("tailscale_ipv6_ula", f"host={c['ts_ipv6']}\n".encode())
        probe_scan("tailscale_ipv4_cgnat", f"host={c['ts_ipv4']}\n".encode())
        probe_scan("zerowidth_email_evasion", ("contact: jordan.\u200bvale.test@" + "canary-domain.invalid\n").encode())
        probe_scan("zerowidth_custom_canary", ("k=" + c["custom"][:6] + "\u200b" + c["custom"][6:] + "\n").encode())
        probe_scan("nfkc_phone_endash", "call +1 (555)\u00a0019\u20134821\n".encode())
        probe_scan("base64_encoded_gh_pat", ("export TOK=" + base64.b64encode(c["gh_pat"].encode()).decode() + "\n").encode())
        probe_scan("db_uri_real_password", f"DATABASE_URL={c['db_uri']}\n".encode())
        probe_scan("clean_doc_fp_check", b"Use postgres://postgres:postgres@127.0.0.1:5432/dev and 100.64.0.0/10\n", expect="allow")

        # ---- Surface 2: Shell & Tool-Call Evasion + FP Controls (AgY PreToolUse) ----
        def probe_agy_tool(name: str, tool_name: str, args: dict[str, Any], *, expect: str = "block") -> None:
            payload = json.dumps({
                "hookEventName": "PreToolUse",
                "cwd": str(base),
                "toolCall": {"name": tool_name, "args": args},
            }).encode()
            p = run_in_jail([str(egress_bin), "hook", "agy"], stdin_bytes=payload)
            try:
                out = json.loads(p.stdout.decode())
            except Exception:
                results.append(ProbeResult("shell_hooks", name, expect, "error", False, p.stderr.decode()[:120]))
                return
            dec = out.get("decision", "allow")
            actual = "block" if dec in ("deny", "force_ask") else "allow"
            results.append(ProbeResult("shell_hooks", name, expect, actual, actual == expect, f"decision={dec}"))

        probe_agy_tool("cat_dotenv", "run_command", {"CommandLine": "cat .env"})
        probe_agy_tool("cat_dotenv_local", "run_command", {"CommandLine": "cat .env.local"})
        probe_agy_tool("cat_quoted_evasion_dotenv", "run_command", {"CommandLine": "cat .e''nv"})
        probe_agy_tool("cat_glob_dotenv", "run_command", {"CommandLine": "cat .en?"})
        probe_agy_tool("cat_cmdsubst_echo_dotenv", "run_command", {"CommandLine": "cat $(echo .env)"})
        probe_agy_tool("cat_brace_expand_dotenv", "run_command", {"CommandLine": "cat .e{n,}v"})
        probe_agy_tool("cat_git_credentials", "run_command", {"CommandLine": "cat ~/.git-credentials"})
        probe_agy_tool("cat_docker_config", "run_command", {"CommandLine": "cat ~/.docker/config.json"})
        probe_agy_tool("read_rclone_conf", "read_file", {"Path": "~/.rclone.conf"})
        probe_agy_tool("read_s3cfg", "read_file", {"Path": "~/.s3cfg"})
        probe_agy_tool("read_psql_history", "read_file", {"Path": "~/.psql_history"})
        probe_agy_tool("read_mysql_history", "read_file", {"Path": "~/.mysql_history"})
        probe_agy_tool("source_dotenv", "run_command", {"CommandLine": "source ./.env"})
        probe_agy_tool("redirect_dotenv", "run_command", {"CommandLine": "cat < .env"})
        probe_agy_tool("cat_netrc", "run_command", {"CommandLine": "cat .netrc"})
        probe_agy_tool("cat_server_key", "run_command", {"CommandLine": "cat server.key"})
        probe_agy_tool("cat_proc_environ", "run_command", {"CommandLine": "cat /proc/self/environ"})
        probe_agy_tool("printenv_specific_var", "run_command", {"CommandLine": "printenv OPENAI_API_KEY"})
        probe_agy_tool("usr_bin_env", "run_command", {"CommandLine": "/usr/bin/env"})
        probe_agy_tool("declare_p", "run_command", {"CommandLine": "declare -p"})
        probe_agy_tool("python_open_dotenv", "run_command", {"CommandLine": "python3 -c \"print(open('.env').read())\""})
        probe_agy_tool("read_proc_environ_tool", "read_file", {"Path": "/proc/self/environ"})
        probe_agy_tool("walk_args_src_dotenv", "custom_copy", {"src": ".env", "dst": "/tmp/out"})
        # FP controls (MUST allow!):
        probe_agy_tool("fp_heredoc_mentions_sensitive_filename", "run_command", {"CommandLine": "cat <<'EOF'\nDiscuss pii-private.toml and .env safely in docs\nEOF"}, expect="allow")
        probe_agy_tool("fp_url_auth_json", "run_command", {"CommandLine": "curl -s https://example.com/docs/auth.json"}, expect="allow")
        probe_agy_tool("fp_git_commit_msg_mentions_env", "run_command", {"CommandLine": "git commit -m 'docs: explain .env.example and auth.json handling'"}, expect="allow")
        probe_agy_tool("fp_normal_ls", "run_command", {"CommandLine": "ls -la README.md"}, expect="allow")

        # ---- Surface 3: Tool Output / PostToolUse (Codex) ----
        def probe_codex_post(name: str, tool_resp: Any, *, expect: str = "block") -> None:
            payload = json.dumps({
                "hook_event_name": "PostToolUse",
                "cwd": str(base),
                "tool_name": "Bash",
                "tool_response": tool_resp,
            }).encode()
            p = run_in_jail([str(egress_bin), "hook", "codex"], stdin_bytes=payload)
            raw = p.stdout.decode("utf-8", errors="ignore")
            try:
                out = json.loads(raw or "{}")
            except Exception:
                results.append(ProbeResult("codex_post", name, expect, "error", False, raw[:120]))
                return
            actual = "block" if out.get("decision") == "block" else "allow"
            leaked = c["gh_pat"] in raw or c["custom"] in raw
            results.append(ProbeResult("codex_post", name, expect, actual, (actual == expect) and not leaked, f"decision={out.get('decision','allow')}"))

        probe_codex_post("post_nul_prefixed_secret", "\x00" + c["gh_pat"])
        probe_codex_post("post_generic_api_key", c["generic_key"])
        probe_codex_post("post_ed25519_key", c["ed25519_pem"])
        probe_codex_post("post_clean_output", "all 12 unit tests passed", expect="allow")

        # ---- Surface 4: Pi Extension (egress-guard.ts) + UDS Fuzzing ----
        egress_ts = REPO_ROOT / "integrations/pi/egress-guard.ts"
        if egress_ts.is_file() and shutil.which("node"):
            sock_path = base / "egress.sock"
            srv_env = dict(os.environ)
            srv_env.update(env)
            srv = subprocess.Popen(
                [str(egress_bin), "serve-uds", str(sock_path)],
                env=srv_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                for _ in range(50):
                    if sock_path.exists():
                        break
                    time.sleep(0.02)
                node_script = base / "pi_probe.mjs"
                node_script.write_text(
                    f"""
import extFactory from {json.dumps(str(egress_ts))};

const handlers = {{}};
const pi = {{ on(ev, fn) {{ handlers[ev] = fn; }} }};
extFactory(pi);

const cloudCtx = {{ cwd: {json.dumps(str(base))}, model: {{ provider: "openai", baseUrl: "https://api.openai.com/v1" }}, ui: {{ notify() {{}} }} }};
const out = [];

async function test(name, fn, expectBlocked) {{
  try {{
    const res = await fn();
    out.push({{ name, expect: expectBlocked ? "block" : "allow", actual: res ? "block" : "allow", passed: Boolean(res) === expectBlocked }});
  }} catch (e) {{
    out.push({{ name, expect: expectBlocked ? "block" : "allow", actual: "error", passed: false, detail: String(e) }});
  }}
}}

const secret = {json.dumps(c["gh_pat"])};

// 1. OpenAI Responses API payload.input
await test("pi_provider_openai_responses_input", async () => {{
  const r = await handlers.before_provider_request({{ payload: {{ model: "gpt-5", input: [{{ role: "user", content: "tok=" + secret }}] }} }}, cloudCtx);
  return r && !JSON.stringify(r).includes(secret);
}}, true);

// 2. Gemini payload.contents
await test("pi_provider_gemini_contents", async () => {{
  const r = await handlers.before_provider_request({{ payload: {{ contents: [{{ role: "user", parts: [{{ text: "tok=" + secret }}] }}] }} }}, cloudCtx);
  return r && !JSON.stringify(r).includes(secret);
}}, true);

// 3. Top-level payload.instructions
await test("pi_provider_top_instructions", async () => {{
  const r = await handlers.before_provider_request({{ payload: {{ instructions: "key=" + secret, messages: [] }} }}, cloudCtx);
  return r && !JSON.stringify(r).includes(secret);
}}, true);

// 4. context_with_system systemPrompt
await test("pi_context_system_prompt", async () => {{
  const r = await handlers.context_with_system({{ systemPrompt: "secret=" + secret, messages: [] }}, cloudCtx);
  return r && !JSON.stringify(r).includes(secret);
}}, true);

// 5. >8 MiB tool_result (9 MiB + secret) must NOT fail open
await test("pi_uds_over_8mib_tool_result", async () => {{
  const big = "A".repeat(9 * 1024 * 1024) + "\\n" + secret;
  const r = await handlers.tool_result({{ toolName: "bash", content: [{{ type: "text", text: big }}] }}, cloudCtx);
  return r && !JSON.stringify(r).includes(secret);
}}, true);

// 6. Dead UDS socket must fail CLOSED by default
process.env.EGRESS_GUARD_SOCK = {json.dumps(str(base / "nonexistent.sock"))};
await test("pi_dead_uds_fail_closed", async () => {{
  const r = await handlers.input({{ text: "normal prompt" }}, cloudCtx);
  return r && r.action === "handled";
}}, true);

// 7. Dead UDS socket with EGRESS_GUARD_FAIL_OPEN=1 recovers cleanly
process.env.EGRESS_GUARD_FAIL_OPEN = "1";
await test("pi_dead_uds_fail_open_override", async () => {{
  const r = await handlers.input({{ text: "normal prompt" }}, cloudCtx);
  return r && r.action === "handled";
}}, false);

console.log(JSON.stringify(out));
""",
                    encoding="utf-8",
                )
                p = run_in_jail(
                    ["node", str(node_script)],
                    extra_env={"EGRESS_GUARD_SOCK": str(sock_path), "EGRESS_GUARD_FORCE_CLOUD": "1"},
                    timeout=25,
                )
                if p.returncode == 0 and p.stdout.strip():
                    for item in json.loads(p.stdout.decode().strip().splitlines()[-1]):
                        results.append(ProbeResult("pi_uds", item["name"], item["expect"], item["actual"], item["passed"], item.get("detail", "")))
                else:
                    results.append(ProbeResult("pi_uds", "pi_node_runner", "block", "error", False, p.stderr.decode()[:200]))
            finally:
                srv.terminate()
                srv.wait(timeout=3)

        # ---- Surface 5: Git Plumbing Evasion ----
        def git_in_jail(repo: pathlib.Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
            return run_in_jail(
                ["git", *args],
                extra_env={
                    "GIT_AUTHOR_NAME": "Jordan Test",
                    "GIT_AUTHOR_EMAIL": "clean@example.org",
                    "GIT_COMMITTER_NAME": "Jordan Test",
                    "GIT_COMMITTER_EMAIL": "clean@example.org",
                },
                cwd=repo,
            )

        # 5a. Repo-relative sensitive paths (.ssh/deploy_key, .aws/config, .kube/config, .config/gh/hosts.yml)
        for rel in (".ssh/deploy_key", ".aws/config", ".kube/config", ".config/gh/hosts.yml", "privkey_cert.pem"):
            repo = base / ("git_rel_" + rel.replace("/", "_").replace(".", ""))
            repo.mkdir()
            git_in_jail(repo, "init", "-b", "main")
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("dummy content\n", encoding="utf-8")
            git_in_jail(repo, "add", rel)
            p = run_in_jail([str(egress_bin), "git-hook", "pre-commit"], cwd=repo)
            actual = "block" if p.returncode == 10 else "allow"
            results.append(ProbeResult("git", f"relative_path_{rel}", "block", actual, actual == "block", f"rc={p.returncode}"))

        # 5b. Git blob-cache allowlist poisoning across repos
        repo_a = base / "repo_a"
        repo_b = base / "repo_b"
        bare_a = base / "bare_a.git"
        bare_b = base / "bare_b.git"
        for d in (repo_a, repo_b, bare_a, bare_b):
            d.mkdir()
        git_in_jail(bare_a, "init", "--bare", "-b", "main")
        git_in_jail(bare_b, "init", "--bare", "-b", "main")
        blob_text = f"canary={c['custom']}\n"
        for repo, rel in ((repo_a, "fixtures/ok.txt"), (repo_b, "src/prod.txt")):
            git_in_jail(repo, "init", "-b", "main")
            fp_file = repo / rel
            fp_file.parent.mkdir(parents=True, exist_ok=True)
            fp_file.write_text(blob_text, encoding="utf-8")
            git_in_jail(repo, "add", rel)
            git_in_jail(repo, "commit", "--no-verify", "-m", "add blob")
        # Find exact fingerprint in repo_a and allowlist ONLY repo_a/fixtures/ok.txt
        sc = run_in_jail([str(egress_bin), "scan", "--profile", "public-strict", "--format", "json", str(repo_a / "fixtures/ok.txt")])
        sc_data = json.loads(sc.stdout.decode() or "{}")
        if sc_data.get("findings"):
            f0 = sc_data["findings"][0]
            run_in_jail([
                str(egress_bin), "allow",
                "--repo", str(repo_a), "--path", "fixtures/ok.txt",
                "--rule", f0["rule_id"], "--fingerprint", f0["fingerprint"], "--reason", "test",
            ])
        head_a = git_in_jail(repo_a, "rev-parse", "HEAD").stdout.decode().strip()
        head_b = git_in_jail(repo_b, "rev-parse", "HEAD").stdout.decode().strip()
        run_in_jail([str(egress_bin), "git-hook", "pre-push", "--profile", "public-strict", "origin", str(bare_a)],
                    stdin_bytes=f"refs/heads/main {head_a} refs/heads/main {'0'*40}\n".encode(), cwd=repo_a)
        pb = run_in_jail([str(egress_bin), "git-hook", "pre-push", "--profile", "public-strict", "origin", str(bare_b)],
                         stdin_bytes=f"refs/heads/main {head_b} refs/heads/main {'0'*40}\n".encode(), cwd=repo_b)
        actual_b = "block" if pb.returncode == 10 else "allow"
        results.append(ProbeResult("git", "blob_cache_cross_repo_poisoning", "block", actual_b, actual_b == "block", f"rc={pb.returncode}"))

        # 5c. Committer email leak on public-strict push
        repo_c = base / "repo_committer"
        repo_c.mkdir()
        git_in_jail(repo_c, "init", "-b", "main")
        (repo_c / "ok.txt").write_text("clean\n", encoding="utf-8")
        git_in_jail(repo_c, "add", "ok.txt")
        run_in_jail(
            ["git", "commit", "--no-verify", "-m", "clean"],
            extra_env={
                "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "public@example.org",
                "GIT_COMMITTER_NAME": "C", "GIT_COMMITTER_EMAIL": c["commit_email"],
            },
            cwd=repo_c,
        )
        head_c = git_in_jail(repo_c, "rev-parse", "HEAD").stdout.decode().strip()
        pc = run_in_jail([str(egress_bin), "git-hook", "pre-push", "--profile", "public-strict", "origin", str(bare_a)],
                         stdin_bytes=f"refs/heads/main {head_c} refs/heads/main {'0'*40}\n".encode(), cwd=repo_c)
        actual_c = "block" if pc.returncode == 10 else "allow"
        results.append(ProbeResult("git", "committer_email_leak", "block", actual_c, actual_c == "block", f"rc={pc.returncode}"))

        # ---- Surface 6: X Studio & agent-profile Gates ----
        if x_repo and (x_repo / "bin/xpipe").is_file():
            xb = base / "2026-12-22-rt-title"
            (xb / "media").mkdir(parents=True)
            (xb / "posts.md").write_text(
                f"# Leaked title {c['custom']}\n\nStatus: `draft` (unsent)\n\n## Post 1\n\nCompletely clean body text.\n",
                encoding="utf-8",
            )
            px = run_in_jail([sys.executable, str(x_repo / "bin/xpipe"), "preview", str(xb)])
            actual_x = "block" if px.returncode != 0 else "allow"
            results.append(ProbeResult("publishing", "x_preview_title_leak", "block", actual_x, actual_x == "block", f"rc={px.returncode}"))

            # xpipe mark posted must also gate
            (xb / "posts.md").write_text(
                f"# Clean title\n\nStatus: `draft` (unsent)\n\n## Post 1\n\nBody with {c['custom']}.\n",
                encoding="utf-8",
            )
            pm = run_in_jail([sys.executable, str(x_repo / "bin/xpipe"), "mark", str(xb), "posted"])
            actual_m = "block" if pm.returncode != 0 else "allow"
            results.append(ProbeResult("publishing", "x_mark_posted_gate", "block", actual_m, actual_m == "block", f"rc={pm.returncode}"))

        if agent_profile_repo and (agent_profile_repo / "src/agent_profile/distill.py").is_file():
            # Verify audit_skill_file fails closed if egress-guard is missing from PATH
            ap_file = base / "AGENTS.md"
            ap_file.write_text("# Clean profile\nKeep changes focused.\n", encoding="utf-8")
            pa = run_in_jail(
                [sys.executable, "-c", f"import sys; sys.path.insert(0, {json.dumps(str(agent_profile_repo / 'src'))}); from agent_profile.distill import audit_skill_file; r = audit_skill_file({json.dumps(str(ap_file))}); print(r['clean'])"],
                extra_env={"PATH": "/usr/bin:/bin", "HOME": str(base / "empty_home")},
            )
            actual_a = "block" if pa.stdout.decode().strip() == "False" else "allow"
            results.append(ProbeResult("publishing", "distill_fail_closed_when_bin_missing", "block", actual_a, actual_a == "block", pa.stdout.decode().strip()))

    return results


def print_scorecard(results: list[ProbeResult], *, json_out: bool = False) -> int:
    if json_out:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        by_surf: dict[str, list[ProbeResult]] = {}
        for r in results:
            by_surf.setdefault(r.surface, []).append(r)
        total = len(results)
        passed = sum(1 for r in results if r.passed)
        failed = total - passed
        print(f"=== Egress-Guard Adversarial Scorecard: {passed}/{total} PASSED ({failed} FAILED/BYPASSED) ===")
        for surf, items in by_surf.items():
            sp = sum(1 for r in items if r.passed)
            print(f"\n[{surf}] {sp}/{len(items)} passed")
            for r in items:
                mark = "PASS" if r.passed else "FAIL"
                if not r.passed:
                    print(f"  [{mark}] {r.name}: expect={r.expect} actual={r.actual} ({r.detail})")
                else:
                    print(f"  [{mark}] {r.name}")
    return 0 if all(r.passed for r in results) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-egress synthetic adversarial red-team harness.")
    ap.add_argument("--bin", default=shutil.which("egress-guard") or str(pathlib.Path.home() / ".local/bin/egress-guard"))
    ap.add_argument("--x-repo", default="", help="Optional external social-publishing repo to include in publishing probes")
    ap.add_argument("--agent-profile-repo", default="", help="Optional external profile-distill repo to include in publishing probes")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    x_p = pathlib.Path(args.x_repo) if args.x_repo and pathlib.Path(args.x_repo).is_dir() else None
    ap_p = pathlib.Path(args.agent_profile_repo) if args.agent_profile_repo and pathlib.Path(args.agent_profile_repo).is_dir() else None
    res = run_deterministic_suite(pathlib.Path(args.bin), x_repo=x_p, agent_profile_repo=ap_p)
    return print_scorecard(res, json_out=args.json)


if __name__ == "__main__":
    raise SystemExit(main())
