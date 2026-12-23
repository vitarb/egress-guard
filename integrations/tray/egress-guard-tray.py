#!/usr/bin/env python3
"""Portable Linux system tray applet for egress-guard.

Displays a lightweight 4-state shield icon in the desktop system tray:
  - Armed (slate/teal): active with 0 locked sessions and no recent blocks
  - Paused (muted/amber): agent hooks temporarily paused/disabled by operator (Git hooks stay active)
  - Locked (amber):     1+ session is egress-grounded or quarantined
  - Alert (red):        block or retry-loop escalation within the last 5 minutes

Supports both Linux tray protocols automatically:
  - Wayland / modern DEs (KDE, GNOME, Sway, Hyprland/Waybar): AyatanaAppIndicator3 / AppIndicator3 (SNI)
  - X11 window managers (i3bar, XFCE, Polybar, awesome, bspwm): Gtk.StatusIcon (XEmbed)

Security & UX guarantees:
  - Layered strictly on `egress-guard unlock --json`, `events --json`, and `pause`/`resume`;
    never reads `pii-private.toml`, transcripts, window titles, or raw secrets.
  - Strict top-level height caps (max 5 locked sessions + overflow submenu; max 4
    coalesced recent block rows) so menus stay compact and never overflow the screen.
  - Operator pause/disable submenu (`15m`, `1h`, or until re-enabled) with one-click
    top-level `Resume Protection` when paused; Git hooks always remain active.
  - Per-session scoped unlock (`--harness` + `--mode`) directly in each session submenu.
  - Jump-to-window when live (`i3`/`sway`/`wmctrl`), falling back to opening the session
    in a local terminal (`$TERMINAL` / standard Linux terminals) when the window is closed.
  - Event-driven via Gio inotify monitors + single one-shot expiry timer (no 30s poll).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import warnings
from typing import Any

# Gtk.StatusIcon is deprecated in GTK3 in favor of SNI, but remains the only native
# XEmbed tray protocol supported by i3bar and classic X11 bars.
warnings.filterwarnings("ignore", category=DeprecationWarning)

ALERT_WINDOW_SECONDS = 300
MAX_TOP_LOCKED = 5
MAX_RECENT_GROUPS = 4
EVENTS_TAIL_LIMIT = 30
RE_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
TERMINAL_FALLBACKS = (
    "x-terminal-emulator",
    "ghostty",
    "alacritty",
    "kitty",
    "wezterm",
    "foot",
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "xterm",
)

ICON_SVGS: dict[str, bytes] = {
    "ok": (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        b'<path d="M12 2.2L4.2 5.4v5.7c0 5.1 3.3 9.7 7.8 10.9 4.5-1.2 7.8-5.8 7.8-10.9V5.4L12 2.2z" '
        b'fill="#1e293b" stroke="#94a3b8" stroke-width="1.8" stroke-linejoin="round"/>'
        b'<path d="M8.6 12.1l2.3 2.3 4.7-4.8" fill="none" stroke="#34d399" '
        b'stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>'
        b"</svg>"
    ),
    "paused": (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        b'<path d="M12 2.2L4.2 5.4v5.7c0 5.1 3.3 9.7 7.8 10.9 4.5-1.2 7.8-5.8 7.8-10.9V5.4L12 2.2z" '
        b'fill="#27272a" stroke="#a1a1aa" stroke-width="1.8" stroke-dasharray="2.4 1.6" stroke-linejoin="round"/>'
        b'<rect x="9.1" y="8.4" width="2.1" height="7.2" rx="0.8" fill="#fbbf24"/>'
        b'<rect x="12.8" y="8.4" width="2.1" height="7.2" rx="0.8" fill="#fbbf24"/>'
        b"</svg>"
    ),
    "locked": (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        b'<path d="M12 2.2L4.2 5.4v5.7c0 5.1 3.3 9.7 7.8 10.9 4.5-1.2 7.8-5.8 7.8-10.9V5.4L12 2.2z" '
        b'fill="#451a03" stroke="#f59e0b" stroke-width="1.9" stroke-linejoin="round"/>'
        b'<rect x="8.8" y="10.8" width="6.4" height="5.2" rx="1.1" fill="#fbbf24"/>'
        b'<path d="M10 10.8V9.2a2 2 0 0 1 4 0v1.6" fill="none" stroke="#fbbf24" '
        b'stroke-width="1.7" stroke-linecap="round"/>'
        b"</svg>"
    ),
    "alert": (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        b'<path d="M12 2.2L4.2 5.4v5.7c0 5.1 3.3 9.7 7.8 10.9 4.5-1.2 7.8-5.8 7.8-10.9V5.4L12 2.2z" '
        b'fill="#450a0a" stroke="#ef4444" stroke-width="2.0" stroke-linejoin="round"/>'
        b'<path d="M12 7.5v5.4" stroke="#fca5a5" stroke-width="2.3" stroke-linecap="round"/>'
        b'<circle cx="12" cy="15.9" r="1.25" fill="#fca5a5"/>'
        b"</svg>"
    ),
}


def resolve_bin(override: str = "") -> str:
    if override:
        return override
    env_bin = os.environ.get("EGRESS_GUARD_BIN", "").strip()
    if env_bin:
        return env_bin
    found = shutil.which("egress-guard")
    if found:
        return found
    local_bin = pathlib.Path.home() / ".local/bin/egress-guard"
    if local_bin.is_file():
        return str(local_bin)
    return "egress-guard"


def cache_dir() -> pathlib.Path:
    if v := os.environ.get("EGRESS_GUARD_CACHE_DIR", "").strip():
        return pathlib.Path(v)
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return pathlib.Path(xdg) / "egress-guard"
    return pathlib.Path.home() / ".cache/egress-guard"


def run_cli_json(eg_bin: str, args: list[str]) -> tuple[bool, list[dict[str, Any]]]:
    try:
        res = subprocess.run(
            [eg_bin, *args],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if res.returncode != 0:
            return False, []
        raw = res.stdout.strip()
        if not raw:
            return True, []
        parsed = json.loads(raw)
        if parsed is None:
            return True, []
        if isinstance(parsed, list):
            return True, parsed
        return False, []
    except Exception:
        return False, []


def run_cli_json_obj(eg_bin: str, args: list[str]) -> tuple[bool, dict[str, Any]]:
    try:
        res = subprocess.run(
            [eg_bin, *args],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if res.returncode != 0:
            return False, {}
        raw = res.stdout.strip()
        if not raw:
            return True, {}
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return True, parsed
        return False, {}
    except Exception:
        return False, {}


def run_cli_action(eg_bin: str, args: list[str]) -> bool:
    try:
        res = subprocess.run(
            [eg_bin, *args],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def parse_rfc3339(ts: str) -> dt.datetime | None:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(ts)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except Exception:
        return None


def compact_age(ts: str, now: dt.datetime) -> str:
    parsed = parse_rfc3339(ts)
    if parsed is None:
        return ""
    secs = max(0, int((now - parsed).total_seconds()))
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m"
    if secs < 86400:
        return f"{secs // 3600}h"
    return f"{secs // 86400}d"


def short_session_tag(sid: str) -> str:
    s = sid.strip()
    for prefix in ("ses_", "conv_", "cid-"):
        if s.startswith(prefix) and len(s) > len(prefix) + 4:
            s = s[len(prefix) :]
            break
    return s[:8] if len(s) > 8 else s


def friendly_rule_label(rule_id: str) -> str:
    r = rule_id.strip().lower()
    if r == "pii.payment-card":
        return "Payment card"
    if r == "pii.ssn-contextual":
        return "SSN"
    if r == "pii.iban":
        return "IBAN"
    if r == "pii.passport-mrz":
        return "Passport"
    if r == "pii.aamva-barcode":
        return "Driver license"
    if r == "pii.exif-gps":
        return "EXIF GPS"
    if r.startswith("pii.private."):
        return "Private PII"
    if r.startswith("pii."):
        return "PII"
    if r == "secret.otpauth-uri":
        return "2FA secret"
    if r == "secret.wifi-qr":
        return "Wi-Fi password"
    if r == "secret.db-uri-password":
        return "DB password"
    if r == "secret.private-key-armored":
        return "Private key"
    if r.startswith("secret."):
        return "Secret"
    if r.startswith("file."):
        return "Credential file"
    if r.startswith("crypto."):
        return "Wallet/key"
    if r == "shell.guard-tamper":
        return "Guard tamper"
    if r in ("shell.env-dump", "shell.inline-env-read"):
        return "Env dump"
    if r.startswith("shell."):
        return "Restricted shell"
    if r == "session.egress-grounded":
        return "Grounded block"
    if r == "session.quarantined":
        return "Quarantined"
    if r == "media.incomplete":
        return "Unscanned media"
    return "Policy block"


def friendly_event_label(ev: dict[str, Any]) -> str:
    rules = [str(r) for r in (ev.get("rules") or []) if r]
    tool = str(ev.get("tool") or "").strip().lower()
    decision = str(ev.get("decision") or "").strip().lower()
    if decision == "grounded" or (rules and rules[0] == "session.egress-grounded"):
        if "search" in tool:
            return "Web search grounded"
        if "fetch" in tool or "url" in tool:
            return "Web fetch grounded"
        if tool in ("shell", "bash", "run_command"):
            return "Network shell grounded"
        return "Outbound tool grounded"
    if rules:
        return friendly_rule_label(rules[0])
    return "Policy block"


def coalesce_events(events: list[dict[str, Any]], max_groups: int = MAX_RECENT_GROUPS) -> list[dict[str, Any]]:
    """Collapse consecutive/equivalent burst events (newest-first) before truncating."""
    if not events:
        return []
    # Events from CLI are oldest-first; walk newest-first and merge equivalent adjacent/near items.
    groups: list[dict[str, Any]] = []
    for ev in reversed(events):
        harness = str(ev.get("harness") or "Agent")
        ws = str(ev.get("workspace") or "")
        tool = str(ev.get("tool") or ev.get("event") or "")
        decision = str(ev.get("decision") or "")
        rules_key = tuple(sorted(str(r) for r in (ev.get("rules") or [])))
        wid = str(ev.get("window_id") or "").strip()
        key = (harness, ws, tool, decision, rules_key, wid)

        matched = None
        for g in groups:
            if g["_key"] == key:
                matched = g
                break
        if matched is not None:
            matched["count"] += 1
            if ev.get("urgency") == "critical":
                matched["urgency"] = "critical"
            continue

        if len(groups) >= max_groups:
            continue
        groups.append(
            {
                "_key": key,
                "timestamp": str(ev.get("timestamp") or ""),
                "harness": harness,
                "workspace": ws,
                "tool": tool,
                "decision": decision,
                "label": friendly_event_label(ev),
                "rules": list(rules_key),
                "urgency": str(ev.get("urgency") or "normal"),
                "window_id": wid,
                "count": 1,
            }
        )
    for g in groups:
        g.pop("_key", None)
    return groups


def query_live_windows() -> tuple[str, dict[str, dict[str, Any]]]:
    """Resolve live desktop windows once per refresh. Never captures or displays window titles."""
    # 1. i3 on X11
    if os.environ.get("DISPLAY") and shutil.which("i3-msg"):
        try:
            res = subprocess.run(["i3-msg", "-t", "get_tree"], capture_output=True, text=True, timeout=2, check=False)
            if res.returncode == 0 and res.stdout.strip():
                tree = json.loads(res.stdout)
                found: dict[str, dict[str, Any]] = {}

                def walk_i3(node: dict[str, Any], ws_num: int | None = None, ws_name: str = "") -> None:
                    if node.get("type") == "workspace":
                        ws_num = node.get("num") if isinstance(node.get("num"), int) else None
                        ws_name = str(node.get("name") or "")
                    wid = node.get("window")
                    if isinstance(wid, int) and wid > 0:
                        if ws_num is not None and ws_num >= 0:
                            label = f"Workspace {ws_num}"
                        elif ws_name == "__i3_scratch":
                            label = "Scratchpad"
                        else:
                            label = "Workspace"
                        found[str(wid)] = {"workspace_label": label, "con_id": node.get("id")}
                    for child in (node.get("nodes") or []) + (node.get("floating_nodes") or []):
                        walk_i3(child, ws_num, ws_name)

                walk_i3(tree)
                return "i3", found
        except Exception:
            pass

    # 2. Sway (matches XWayland XID via node["window"] to resolve real Sway con_id)
    if os.environ.get("SWAYSOCK") and shutil.which("swaymsg"):
        try:
            res = subprocess.run(["swaymsg", "-t", "get_tree"], capture_output=True, text=True, timeout=2, check=False)
            if res.returncode == 0 and res.stdout.strip():
                tree = json.loads(res.stdout)
                found = {}

                def walk_sway(node: dict[str, Any], ws_num: int | None = None, ws_name: str = "") -> None:
                    if node.get("type") == "workspace":
                        ws_num = node.get("num") if isinstance(node.get("num"), int) else None
                        ws_name = str(node.get("name") or "")
                    wid = node.get("window")
                    if isinstance(wid, int) and wid > 0:
                        if ws_num is not None and ws_num >= 0:
                            label = f"Workspace {ws_num}"
                        elif ws_name == "__i3_scratch":
                            label = "Scratchpad"
                        else:
                            label = "Workspace"
                        found[str(wid)] = {"workspace_label": label, "con_id": node.get("id")}
                    for child in (node.get("nodes") or []) + (node.get("floating_nodes") or []):
                        walk_sway(child, ws_num, ws_name)

                walk_sway(tree)
                return "sway", found
        except Exception:
            pass

    # 3. Generic X11 fallback via wmctrl -l
    if os.environ.get("DISPLAY") and shutil.which("wmctrl"):
        try:
            res = subprocess.run(["wmctrl", "-l"], capture_output=True, text=True, timeout=2, check=False)
            if res.returncode == 0:
                found = {}
                for ln in res.stdout.splitlines():
                    parts = ln.split(None, 3)
                    if len(parts) >= 2 and parts[0].startswith("0x"):
                        try:
                            xid = str(int(parts[0], 16))
                            desk = int(parts[1])
                            label = f"Desktop {desk + 1}" if desk >= 0 else "Desktop"
                            found[xid] = {"workspace_label": label, "con_id": None}
                        except ValueError:
                            continue
                return "x11", found
        except Exception:
            pass

    return "none", {}


def focus_resolved_window(wm_kind: str, window_id: str, meta: dict[str, Any] | None) -> bool:
    wid = str(window_id).strip()
    if not wid.isdigit() or wid == "0":
        return False
    if wm_kind == "i3" and meta is not None and shutil.which("i3-msg"):
        res = subprocess.run(["i3-msg", f"[id={wid}]", "focus"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return res.returncode == 0
    if wm_kind == "sway" and meta is not None and meta.get("con_id") and shutil.which("swaymsg"):
        res = subprocess.run(
            ["swaymsg", f"[con_id={meta['con_id']}]", "focus"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return res.returncode == 0
    if shutil.which("wmctrl"):
        res = subprocess.run(["wmctrl", "-i", "-a", hex(int(wid))], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if res.returncode == 0:
            return True
    if shutil.which("xdotool"):
        res = subprocess.run(["xdotool", "windowactivate", wid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return res.returncode == 0
    return False


def extra_user_bin_dirs() -> list[str]:
    home = pathlib.Path.home()
    candidates = [
        home / ".local/bin",
        home / ".npm-global/bin",
        home / ".cargo/bin",
        home / "go/bin",
        home / ".bun/bin",
        home / ".gemini/antigravity-cli/bin",
    ]
    return [str(p) for p in candidates if p.is_dir()]


def augmented_path() -> str:
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    seen = set(parts)
    for d in extra_user_bin_dirs():
        if d not in seen:
            parts.append(d)
            seen.add(d)
    return os.pathsep.join(parts)


def find_user_binary(name: str) -> str | None:
    cand = name.strip()
    if not cand or any(ch in cand for ch in ("\x00", "\n", "\r")):
        return None
    if os.sep in cand:
        p = pathlib.Path(cand)
        return str(p) if (p.is_file() and os.access(p, os.X_OK)) else None
    return shutil.which(cand, path=augmented_path())


def resolve_terminal() -> str | None:
    env_term = os.environ.get("TERMINAL", "").strip()
    if env_term and " " not in env_term:
        found = find_user_binary(env_term)
        if found:
            return found
    for name in TERMINAL_FALLBACKS:
        found = find_user_binary(name)
        if found:
            return found
    return None


def safe_existing_cwd(cwd: str) -> str | None:
    s = cwd.strip()
    if not s or len(s) > 1024 or any(ch in s for ch in ("\x00", "\n", "\r")):
        return None
    p = pathlib.Path(s)
    if p.is_absolute() and p.is_dir():
        return str(p)
    return None


def build_session_resume_argv(harness: str, session_id: str, cwd: str = "") -> list[str] | None:
    """Build a direct, shell-free argv to inspect a session in its native CLI harness.

    Never unlocks the session and never passes an auto-prompt. Rejects any session ID
    that does not match a strict alphanumeric-leading allowlist so flags cannot be injected.
    """
    sid = session_id.strip()
    if not RE_SAFE_SESSION_ID.match(sid):
        return None

    h = harness.strip().lower()
    work_dir = safe_existing_cwd(cwd)

    if h == "opencode":
        bin_path = find_user_binary("opencode")
        if not bin_path:
            return None
        argv = [bin_path, "--session", sid]
        if work_dir:
            argv.append(work_dir)
        return argv
    if h in ("agy", "antigravity"):
        bin_path = find_user_binary("agy")
        return [bin_path, "--conversation", sid] if bin_path else None
    if h == "pi":
        bin_path = find_user_binary("pi")
        return [bin_path, "--session", sid] if bin_path else None
    if h == "codex":
        bin_path = find_user_binary("codex")
        if not bin_path:
            return None
        argv = [bin_path, "resume"]
        if work_dir:
            argv += ["-C", work_dir]
        argv.append(sid)
        return argv
    if h in ("claude", "claude code"):
        bin_path = find_user_binary("claude")
        return [bin_path, "--resume", sid] if bin_path else None
    if h in ("gemini", "gemini cli"):
        bin_path = find_user_binary("gemini")
        return [bin_path, "--resume", sid] if bin_path else None
    return None


def build_terminal_argv(term_bin: str, cmd_argv: list[str], cwd: str = "") -> list[str]:
    base = pathlib.Path(term_bin).name.lower()
    work_dir = safe_existing_cwd(cwd)
    if base == "ghostty":
        args = [term_bin]
        if work_dir:
            args.append(f"--working-directory={work_dir}")
        return [*args, "-e", *cmd_argv]
    if base == "alacritty":
        args = [term_bin]
        if work_dir:
            args += ["--working-directory", work_dir]
        return [*args, "-e", *cmd_argv]
    if base == "kitty":
        args = [term_bin]
        if work_dir:
            args += ["--directory", work_dir]
        return [*args, "--", *cmd_argv]
    if base == "wezterm":
        args = [term_bin, "start"]
        if work_dir:
            args += ["--cwd", work_dir]
        return [*args, "--", *cmd_argv]
    if base == "foot":
        args = [term_bin]
        if work_dir:
            args += ["-D", work_dir]
        return [*args, *cmd_argv]
    if base == "gnome-terminal":
        args = [term_bin]
        if work_dir:
            args.append(f"--working-directory={work_dir}")
        return [*args, "--", *cmd_argv]
    if base == "konsole":
        args = [term_bin]
        if work_dir:
            args += ["--workdir", work_dir]
        return [*args, "-e", *cmd_argv]
    if base == "xfce4-terminal":
        args = [term_bin]
        if work_dir:
            args.append(f"--working-directory={work_dir}")
        return [*args, "-x", *cmd_argv]
    return [term_bin, "-e", *cmd_argv]


def open_session_in_terminal(harness: str, session_id: str, cwd: str = "") -> bool:
    cmd_argv = build_session_resume_argv(harness, session_id, cwd)
    term_bin = resolve_terminal()
    if not cmd_argv or not term_bin:
        return False
    work_dir = safe_existing_cwd(cwd) or str(pathlib.Path.home())
    full_argv = build_terminal_argv(term_bin, cmd_argv, work_dir)
    env = os.environ.copy()
    env["PATH"] = augmented_path()
    try:
        subprocess.Popen(
            full_argv,
            cwd=work_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except Exception:
        return False


def compact_remaining(ts: str, now: dt.datetime) -> str:
    parsed = parse_rfc3339(ts)
    if parsed is None:
        return ""
    secs = max(0, int((parsed - now).total_seconds()))
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{(secs + 59) // 60}m"
    return f"{secs // 3600}h{(secs % 3600) // 60:02d}m"


def compute_snapshot(eg_bin: str, now: dt.datetime | None = None, *, resolve_windows: bool = True) -> dict[str, Any]:
    now = now or dt.datetime.now(dt.timezone.utc)
    ok_lock, locked = run_cli_json(eg_bin, ["unlock", "--json"])
    ok_ev, raw_events = run_cli_json(eg_bin, ["events", "--json", "-n", str(EVENTS_TAIL_LIMIT)])
    ok_pause, pause_obj = run_cli_json_obj(eg_bin, ["pause", "--status", "--json"])

    cli_ok = ok_lock and ok_ev and ok_pause
    wm_kind, live_windows = query_live_windows() if resolve_windows else ("none", {})

    paused = bool(pause_obj.get("paused")) if ok_pause else False
    pause_expires_at = str(pause_obj.get("expires_at") or "").strip() if paused else ""
    pause_expires_in: int | None = None
    if paused and pause_expires_at:
        exp_dt = parse_rfc3339(pause_expires_at)
        if exp_dt is not None:
            rem = int((exp_dt - now).total_seconds())
            if rem <= 0:
                paused = False
                pause_expires_at = ""
            else:
                pause_expires_in = max(2, rem + 2)

    # Determine newest alert timestamp and next one-shot expiry time (seconds).
    recent_alert = False
    alert_expires_in: int | None = None
    for ev in reversed(raw_events):
        parsed = parse_rfc3339(str(ev.get("timestamp", "")))
        if parsed is None:
            continue
        age = (now - parsed).total_seconds()
        if age <= ALERT_WINDOW_SECONDS:
            recent_alert = True
            rem = max(2, int(ALERT_WINDOW_SECONDS - age) + 2)
            if alert_expires_in is None or rem > alert_expires_in:
                alert_expires_in = rem
            break

    # Partition newest-first: quarantined first, then grounded.
    quarantined = [r for r in locked if r.get("mode") == "quarantined"]
    grounded = [r for r in locked if r.get("mode") != "quarantined"]
    ordered_locked = quarantined + grounded

    if not cli_ok:
        state = "alert"
        summary = "Status unavailable"
    elif paused:
        state = "paused"
        rem_lbl = compact_remaining(pause_expires_at, now) if pause_expires_at else ""
        summary = f"Paused ({rem_lbl} left)" if rem_lbl else "Disabled (agent hooks)"
    elif recent_alert:
        state = "alert"
        summary = f"{len(ordered_locked)} locked · recent block" if ordered_locked else "Recent block"
    elif ordered_locked:
        state = "locked"
        summary = f"{len(ordered_locked)} locked"
    else:
        state = "ok"
        summary = "Armed"

    next_expiry: int | None = None
    for candidate in (alert_expires_in, pause_expires_in):
        if isinstance(candidate, int) and candidate > 0:
            if next_expiry is None or candidate < next_expiry:
                next_expiry = candidate

    return {
        "ok": cli_ok,
        "state": state,
        "summary": summary,
        "paused": paused,
        "pause_expires_at": pause_expires_at,
        "locked_count": len(ordered_locked),
        "grounded_count": len(grounded),
        "quarantined_count": len(quarantined),
        "alert_expires_in": next_expiry,
        "wm_kind": wm_kind,
        "live_windows": live_windows,
        "quarantined": quarantined,
        "grounded": grounded,
        "locked": ordered_locked,
        "events": coalesce_events(raw_events, MAX_RECENT_GROUPS),
    }


def materialize_svg_icons() -> pathlib.Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    icon_dir = pathlib.Path(runtime) / f"egress-guard-tray-{os.getuid()}"
    icon_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, svg in ICON_SVGS.items():
        target = icon_dir / f"egress-guard-{name}.svg"
        if not target.is_file() or target.read_bytes() != svg:
            target.write_bytes(svg)
    return icon_dir


def load_indicator_module() -> Any | None:
    import gi

    for mod_name in ("AyatanaAppIndicator3", "AppIndicator3"):
        try:
            gi.require_version(mod_name, "0.1")
            return __import__(f"gi.repository.{mod_name}", fromlist=[mod_name])
        except Exception:
            continue
    return None


def pick_backend(requested: str) -> tuple[str, Any | None]:
    has_wayland = bool(os.environ.get("WAYLAND_DISPLAY", "").strip())
    has_x11 = bool(os.environ.get("DISPLAY", "").strip())
    ind_mod = load_indicator_module()

    if requested == "sni":
        if ind_mod is None:
            raise RuntimeError("SNI backend requested but AyatanaAppIndicator3/AppIndicator3 is not installed.")
        return "sni", ind_mod
    if requested == "xembed":
        if not has_x11:
            raise RuntimeError("XEmbed backend requested but DISPLAY is not set.")
        return "xembed", None

    if has_wayland and ind_mod is not None:
        return "sni", ind_mod
    if has_x11:
        return "xembed", None
    if ind_mod is not None:
        return "sni", ind_mod
    raise RuntimeError("No graphical display detected (DISPLAY/WAYLAND_DISPLAY unset).")


def run_self_test(eg_bin: str) -> int:
    import gi

    gi.require_version("GdkPixbuf", "2.0")
    from gi.repository import GdkPixbuf

    for state_name, svg in ICON_SVGS.items():
        loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
        loader.write(svg)
        loader.close()
        pb = loader.get_pixbuf()
        if pb is None or pb.get_width() != 24 or pb.get_height() != 24:
            print(f"FAIL: icon {state_name} failed to render", file=sys.stderr)
            return 1

    snap = compute_snapshot(eg_bin, resolve_windows=False)
    if not snap["ok"] or snap["state"] not in ("ok", "paused", "locked", "alert"):
        print(f"FAIL: unexpected state {snap}", file=sys.stderr)
        return 1
    # Verify unsafe session IDs are always rejected by terminal launcher builder.
    for bad_sid in ("", "--dangerously-skip-permissions", "-e", "ses;id", "../etc/passwd"):
        if build_session_resume_argv("opencode", bad_sid) is not None:
            print(f"FAIL: unsafe session_id accepted: {bad_sid!r}", file=sys.stderr)
            return 1
    if build_session_resume_argv("cursor", "valid-123") is not None:
        print("FAIL: IDE-only harness unexpectedly built CLI argv", file=sys.stderr)
        return 1
    icon_dir = materialize_svg_icons()
    for state_name in ICON_SVGS:
        if not (icon_dir / f"egress-guard-{state_name}.svg").is_file():
            print(f"FAIL: missing icon file for {state_name}", file=sys.stderr)
            return 1
    print(f"OK: tray self-test passed (state={snap['state']}, summary={snap['summary']})")
    return 0


class EgressTrayApp:
    def __init__(self, eg_bin: str, backend: str, ind_mod: Any | None) -> None:
        import gi

        gi.require_version("Gtk", "3.0")
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf, Gio, GLib, Gtk

        self.Gtk = Gtk
        self.Gio = Gio
        self.GLib = GLib
        self.GdkPixbuf = GdkPixbuf
        self.eg_bin = eg_bin
        self.backend = backend
        self.ind_mod = ind_mod
        self.monitors: dict[str, Any] = {}
        self.pending_refresh_id: int = 0
        self.alert_expiry_id: int = 0
        self.snapshot: dict[str, Any] = compute_snapshot(eg_bin)

        self.pixbufs: dict[str, Any] = {}
        for name, svg in ICON_SVGS.items():
            loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
            loader.write(svg)
            loader.close()
            self.pixbufs[name] = loader.get_pixbuf()

        self.icon_dir = materialize_svg_icons() if backend == "sni" else None
        self.status_icon: Any | None = None
        self.indicator: Any | None = None
        self.menu: Any = self._build_menu()

        if backend == "sni" and ind_mod is not None:
            self.indicator = ind_mod.Indicator.new(
                "egress-guard",
                f"egress-guard-{self.snapshot['state']}",
                ind_mod.IndicatorCategory.SYSTEM_SERVICES,
            )
            if self.icon_dir is not None and hasattr(self.indicator, "set_icon_theme_path"):
                self.indicator.set_icon_theme_path(str(self.icon_dir))
            self.indicator.set_status(ind_mod.IndicatorStatus.ACTIVE)
            self.indicator.set_menu(self.menu)
        else:
            self.status_icon = Gtk.StatusIcon()
            self.status_icon.set_visible(True)
            self.status_icon.connect("popup-menu", self._on_popup_menu)
            self.status_icon.connect("activate", self._on_activate)

        self._apply_visual_state()
        self._sync_monitors()
        self._schedule_alert_expiry()

    def _add_insensitive(self, menu: Any, label: str) -> None:
        item = self.Gtk.MenuItem(label=label)
        item.set_sensitive(False)
        menu.append(item)

    def _session_base_label(self, rec: dict[str, Any], now: dt.datetime) -> str:
        harness = str(rec.get("harness_display") or rec.get("harness") or "Agent")
        ws = str(rec.get("workspace") or "").strip()
        summary = str(rec.get("summary") or "Policy lock")
        age = compact_age(str(rec.get("locked_at") or ""), now)
        parts = [harness]
        if ws and ws != "session":
            parts.append(ws)
        parts.append(summary)
        if age:
            parts.append(age)
        return " · ".join(parts)

    def _build_session_item(self, rec: dict[str, Any], label: str, term_bin: str | None) -> Any:
        Gtk = self.Gtk
        mode = str(rec.get("mode") or "grounded")
        harness_key = str(rec.get("harness") or "")
        sid = str(rec.get("session_id") or "")
        cwd = str(rec.get("cwd") or "")
        wid = str(rec.get("window_id") or "").strip()
        rule_ids = [str(r) for r in (rec.get("rule_ids") or []) if r]
        live_windows = self.snapshot["live_windows"]
        wm_kind = self.snapshot["wm_kind"]
        win_meta = live_windows.get(wid) if wid else None

        row = Gtk.MenuItem(label=label)
        sub = Gtk.Menu()

        # 1. Primary navigation: focus live window, or open session in a terminal if closed.
        if win_meta is not None:
            ws_lbl = str(win_meta.get("workspace_label") or "Window")
            jump_item = Gtk.MenuItem(label=f"Jump to Window · {ws_lbl}")
            jump_item.connect("activate", lambda _w, w=wid, m=win_meta, k=wm_kind: focus_resolved_window(k, w, m))
            sub.append(jump_item)
        elif term_bin and build_session_resume_argv(harness_key, sid, cwd):
            open_label = "Open Session in Terminal" if mode == "grounded" else "Inspect in Terminal (Quarantined)"
            open_item = Gtk.MenuItem(label=open_label)
            open_item.connect("activate", lambda _w, h=harness_key, s=sid, d=cwd: open_session_in_terminal(h, s, d))
            sub.append(open_item)
        else:
            self._add_insensitive(sub, "Window unavailable")

        sub.append(Gtk.SeparatorMenuItem())

        # 2. Direct one-click scoped unlock (already 1 level deep inside session submenu).
        if mode == "grounded":
            unlock_item = Gtk.MenuItem(label="Unlock Egress")
            unlock_item.connect("activate", lambda _w, s=sid, h=harness_key: self._do_unlock_scoped(s, h, "grounded"))
            sub.append(unlock_item)
        else:
            clear_item = Gtk.MenuItem(label="Clear Quarantine")
            clear_item.connect("activate", lambda _w, s=sid, h=harness_key: self._do_unlock_scoped(s, h, "quarantined"))
            sub.append(clear_item)

        sub.append(Gtk.SeparatorMenuItem())

        # 3. Compact sanitized details footer (never displays raw cwd or secrets).
        self._add_insensitive(sub, f"Session   {short_session_tag(sid)}")
        if rule_ids:
            self._add_insensitive(sub, f"Rule      {', '.join(rule_ids[:2])}")

        row.set_submenu(sub)
        return row

    def _render_session_rows(self, records: list[dict[str, Any]], now: dt.datetime, term_bin: str | None) -> list[Any]:
        # Disambiguate identical row labels with a short session tag only when needed.
        base_labels = [self._session_base_label(r, now) for r in records]
        counts: dict[str, int] = {}
        for lbl in base_labels:
            counts[lbl] = counts.get(lbl, 0) + 1

        items: list[Any] = []
        for rec, lbl in zip(records, base_labels):
            if counts[lbl] > 1:
                lbl = f"{lbl} · #{short_session_tag(str(rec.get('session_id') or ''))}"
            items.append(self._build_session_item(rec, f"  {lbl}", term_bin))
        return items

    def _build_menu(self) -> Any:
        Gtk = self.Gtk
        menu = Gtk.Menu()
        snap = self.snapshot
        now = dt.datetime.now(dt.timezone.utc)
        term_bin = resolve_terminal()

        self._add_insensitive(menu, f"Egress Guard · {snap['summary']}")
        if snap["ok"]:
            if snap["paused"]:
                resume_item = Gtk.MenuItem(label="Resume Protection")
                resume_item.connect("activate", lambda _w: self._do_resume())
                menu.append(resume_item)
                self._add_insensitive(menu, "  Git hooks remain active")
            else:
                pause_parent = Gtk.MenuItem(label="Pause / Disable Guard")
                pause_sub = Gtk.Menu()
                p15 = Gtk.MenuItem(label="Pause for 15 minutes")
                p15.connect("activate", lambda _w: self._do_pause("15m"))
                pause_sub.append(p15)
                p60 = Gtk.MenuItem(label="Pause for 1 hour")
                p60.connect("activate", lambda _w: self._do_pause("1h"))
                pause_sub.append(p60)
                pause_sub.append(Gtk.SeparatorMenuItem())
                p_inf = Gtk.MenuItem(label="Disable until re-enabled")
                p_inf.connect("activate", lambda _w: self._do_pause(""))
                pause_sub.append(p_inf)
                pause_parent.set_submenu(pause_sub)
                menu.append(pause_parent)
        menu.append(Gtk.SeparatorMenuItem())

        if not snap["ok"]:
            self._add_insensitive(menu, "Unable to query egress-guard CLI")
        else:
            quarantined = snap["quarantined"]
            grounded = snap["grounded"]

            # Enforce strict top-level cap (MAX_TOP_LOCKED) so menu never overflows the screen.
            # Prioritize quarantined sessions first, then newest grounded sessions; fold rest cleanly.
            top_q = quarantined[:MAX_TOP_LOCKED]
            rem_slots = max(0, MAX_TOP_LOCKED - len(top_q))
            top_g = grounded[:rem_slots]
            overflow = quarantined[len(top_q) :] + grounded[len(top_g) :]

            if top_q:
                self._add_insensitive(menu, f"QUARANTINED · {len(quarantined)}")
                for item in self._render_session_rows(top_q, now, term_bin):
                    menu.append(item)
            if top_g:
                if top_q:
                    menu.append(Gtk.SeparatorMenuItem())
                self._add_insensitive(menu, f"EGRESS GROUNDED · {len(grounded)}")
                for item in self._render_session_rows(top_g, now, term_bin):
                    menu.append(item)
            if overflow:
                more_parent = Gtk.MenuItem(label=f"  More locked sessions ({len(overflow)})")
                more_menu = Gtk.Menu()
                for item in self._render_session_rows(overflow[:20], now, term_bin):
                    more_menu.append(item)
                if len(overflow) > 20:
                    self._add_insensitive(more_menu, f"… and {len(overflow) - 20} more (use CLI `egress-guard unlock`)")
                more_parent.set_submenu(more_menu)
                menu.append(more_parent)
            if not top_q and not top_g:
                self._add_insensitive(menu, "No locked sessions")

        menu.append(Gtk.SeparatorMenuItem())

        events = snap["events"]
        if events:
            self._add_insensitive(menu, "RECENT BLOCKS")
            live_windows = snap["live_windows"]
            wm_kind = snap["wm_kind"]
            for ev in events:
                harness = ev["harness"]
                ws = ev["workspace"]
                lbl = ev["label"]
                cnt = f" ×{ev['count']}" if ev["count"] > 1 else ""
                age = compact_age(ev["timestamp"], now)
                urg = "!" if ev["urgency"] == "critical" else ""
                parts = [harness]
                if ws and ws != "session":
                    parts.append(ws)
                parts.append(f"{lbl}{cnt}")
                if age:
                    parts.append(age)
                row_text = "  " + ("[! ] " if urg else "") + " · ".join(parts)
                item = Gtk.MenuItem(label=row_text)
                wid = ev["window_id"]
                win_meta = live_windows.get(wid) if wid else None
                if win_meta is not None:
                    item.connect("activate", lambda _w, w=wid, m=win_meta, k=wm_kind: focus_resolved_window(k, w, m))
                else:
                    item.set_sensitive(False)
                menu.append(item)

            clear_ev = Gtk.MenuItem(label="Clear Recent Events")
            clear_ev.connect("activate", lambda _w: self._do_clear_events())
            menu.append(clear_ev)
        else:
            self._add_insensitive(menu, "No recent blocks")

        menu.append(Gtk.SeparatorMenuItem())

        refresh_item = Gtk.MenuItem(label="Refresh")
        refresh_item.connect("activate", lambda _w: self.refresh_now())
        menu.append(refresh_item)

        quit_item = Gtk.MenuItem(label="Quit")
        quit_item.connect("activate", lambda _w: self.Gtk.main_quit())
        menu.append(quit_item)

        menu.show_all()
        return menu

    def _apply_visual_state(self) -> None:
        state = self.snapshot["state"]
        tooltip = f"Egress Guard — {self.snapshot['summary']}"
        if self.status_icon is not None:
            self.status_icon.set_from_pixbuf(self.pixbufs[state])
            self.status_icon.set_tooltip_text(tooltip)
        if self.indicator is not None:
            icon_name = f"egress-guard-{state}"
            if hasattr(self.indicator, "set_icon_full"):
                self.indicator.set_icon_full(icon_name, tooltip)
            else:
                self.indicator.set_icon(icon_name)
            self.indicator.set_menu(self.menu)

    def _schedule_alert_expiry(self) -> None:
        if self.alert_expiry_id:
            self.GLib.source_remove(self.alert_expiry_id)
            self.alert_expiry_id = 0
        secs = self.snapshot.get("alert_expires_in")
        if isinstance(secs, int) and secs > 0:
            self.alert_expiry_id = self.GLib.timeout_add_seconds(secs, self._on_alert_expired)

    def _on_alert_expired(self) -> bool:
        self.alert_expiry_id = 0
        self.refresh_now()
        return False

    def _on_popup_menu(self, icon: Any, button: int, activate_time: int) -> None:
        self.refresh_now()
        self.menu.popup(None, None, self.Gtk.StatusIcon.position_menu, icon, button, activate_time)

    def _on_activate(self, icon: Any) -> None:
        self.refresh_now()
        self.menu.popup(None, None, self.Gtk.StatusIcon.position_menu, icon, 0, self.Gtk.get_current_event_time())

    def _do_unlock_scoped(self, sid: str, harness: str, mode: str) -> None:
        args = ["unlock"]
        if harness:
            args += ["--harness", harness]
        if mode:
            args += ["--mode", mode]
        args.append(sid)
        run_cli_action(self.eg_bin, args)
        self.refresh_now()

    def _do_pause(self, duration: str) -> None:
        args = ["pause"]
        if duration:
            args += ["--for", duration]
        run_cli_action(self.eg_bin, args)
        self.refresh_now()

    def _do_resume(self) -> None:
        run_cli_action(self.eg_bin, ["resume"])
        self.refresh_now()

    def _do_clear_events(self) -> None:
        run_cli_action(self.eg_bin, ["events", "--clear"])
        self.refresh_now()

    def _watch_dir(self, path: pathlib.Path) -> None:
        key = str(path)
        if key in self.monitors or not path.is_dir():
            return
        try:
            gfile = self.Gio.File.new_for_path(key)
            mon = gfile.monitor_directory(self.Gio.FileMonitorFlags.NONE, None)
            mon.connect("changed", self._on_fs_changed)
            self.monitors[key] = mon
        except Exception:
            pass

    def _sync_monitors(self) -> None:
        root = cache_dir()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._watch_dir(root)
        for sub_name in ("egress-grounded", "agy-tainted", "claude-tainted"):
            sub = root / sub_name
            if sub.is_dir():
                self._watch_dir(sub)
                if sub_name == "egress-grounded":
                    for child in sub.iterdir():
                        if child.is_dir():
                            self._watch_dir(child)

    def _on_fs_changed(self, *_args: Any) -> None:
        if self.pending_refresh_id:
            return
        self.pending_refresh_id = self.GLib.timeout_add(250, self._run_debounced_refresh)

    def _run_debounced_refresh(self) -> bool:
        self.pending_refresh_id = 0
        self._sync_monitors()
        self.refresh_now()
        return False

    def refresh_now(self) -> None:
        self.snapshot = compute_snapshot(self.eg_bin)
        self.menu = self._build_menu()
        self._apply_visual_state()
        self._schedule_alert_expiry()

    def run(self) -> int:
        try:
            from gi.repository import GLibUnix  # type: ignore[attr-defined]

            GLibUnix.signal_add(self.GLib.PRIORITY_DEFAULT, signal.SIGINT, self._quit_signal)
            GLibUnix.signal_add(self.GLib.PRIORITY_DEFAULT, signal.SIGTERM, self._quit_signal)
        except Exception:
            self.GLib.unix_signal_add(self.GLib.PRIORITY_DEFAULT, signal.SIGINT, self._quit_signal)
            self.GLib.unix_signal_add(self.GLib.PRIORITY_DEFAULT, signal.SIGTERM, self._quit_signal)
        self.Gtk.main()
        return 0

    def _quit_signal(self) -> bool:
        self.Gtk.main_quit()
        return False


def main() -> int:
    ap = argparse.ArgumentParser(description="Portable Linux system tray applet for egress-guard.")
    ap.add_argument("--bin", default="", help="Path to egress-guard binary")
    ap.add_argument("--backend", choices=("auto", "xembed", "sni"), default="auto", help="Tray backend selection")
    ap.add_argument("--dump-state", action="store_true", help="Print computed tray JSON state and exit")
    ap.add_argument("--self-test", action="store_true", help="Verify SVG icons and CLI state parsing headlessly")
    args = ap.parse_args()

    eg_bin = resolve_bin(args.bin)
    if args.dump_state:
        print(json.dumps(compute_snapshot(eg_bin), indent=2))
        return 0
    if args.self_test:
        return run_self_test(eg_bin)

    try:
        backend, ind_mod = pick_backend(args.backend)
    except RuntimeError as exc:
        print(f"[egress-guard-tray] {exc}", file=sys.stderr)
        return 1

    app = EgressTrayApp(eg_bin, backend, ind_mod)
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
