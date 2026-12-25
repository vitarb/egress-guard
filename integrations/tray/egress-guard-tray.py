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
  - Layered strictly on `egress-guard unlock --json`, `events --json`, `pause`/`resume`, and
    `investigate --probe/--print-diagnostic`; never reads `pii-private.toml`, transcripts,
    window titles, or raw secrets.
  - The main menu shows up to three locked sessions and four recent block groups.
    Additional locks go under More Locked Sessions. Empty sections stay hidden.
  - Portable GTK submenus on every locked session and recent block (work across both X11
    `Gtk.StatusIcon` and Wayland/SNI) with plain-English explanations, an
    `Investigate with` submenu, `Jump to Window` / `Open Session in Terminal`, and
    `Copy Diagnostic Summary`.
  - Operator pause/disable submenu (`15m`, `1h`, or until re-enabled) with one-click
    top-level `Resume Protection` when paused; Git hooks always remain active.
  - Event-driven via Gio inotify monitors + single one-shot expiry timer (no 30s poll).
"""

from __future__ import annotations

import argparse
from collections import Counter
import datetime as dt
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import textwrap
import warnings
from typing import Any

# Gtk.StatusIcon is deprecated in GTK3 in favor of SNI, but remains the only native
# XEmbed tray protocol supported by i3bar and classic X11 bars.
warnings.filterwarnings("ignore", category=DeprecationWarning)

ALERT_WINDOW_SECONDS = 300
COALESCE_WINDOW_SECONDS = 300
MAX_INLINE_LOCKS = 3
MAX_LOCKED_ROWS = 17
MAX_RECENT_GROUPS = 4
MAX_MENU_LINE_CHARS = 74
EVENTS_TAIL_LIMIT = 40
RE_SAFE_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
RE_SYNTHETIC_PI_SESSION = re.compile(r"^(?:pid-|pi-)[0-9]+$")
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
    if r == "shell.glob_unresolved":
        return "Unresolved shell glob"
    if r == "policy.ambiguous":
        return "Ambiguous match"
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


def sanitize_menu_text(text: str) -> str:
    cleaned = "".join(ch if (ord(ch) >= 0x20 and ord(ch) != 0x7F) else " " for ch in str(text or ""))
    return " ".join(cleaned.split())


def truncate_label(text: str, max_len: int = MAX_MENU_LINE_CHARS) -> str:
    s = sanitize_menu_text(text)
    if len(s) <= max_len:
        return s
    return s[: max(1, max_len - 1)].rstrip() + "…"


def activity_label(record: dict[str, Any], reason: str, age: str, *, suffix: str = "") -> str:
    """Keep the cause, repeat count and age visible even for long workspace names."""
    harness = truncate_label(record.get("harness_display") or record.get("harness") or "Agent", 16)
    workspace = sanitize_menu_text(record.get("workspace") or "")
    parts = [harness]
    if workspace and workspace != "session":
        parts.append(truncate_label(workspace, 18))
    prefix = " · ".join(parts) + " · "
    tail = suffix + (f" · {age}" if age else "")
    return prefix + truncate_label(reason, MAX_MENU_LINE_CHARS - len(prefix) - len(tail)) + tail


def wrap_menu_lines(text: str, width: int = 62, max_lines: int = 2) -> list[str]:
    s = sanitize_menu_text(text)
    if not s:
        return []
    lines = textwrap.wrap(s, width=width, break_long_words=True, break_on_hyphens=False)
    if len(lines) <= max_lines:
        return lines
    kept = lines[:max_lines]
    kept[-1] = truncate_label(kept[-1], max_len=width)
    return kept


def format_bytes_compact(n: Any) -> str:
    if not isinstance(n, int) or n < 0:
        return ""
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.0f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def is_synthetic_session_id(sid: str) -> bool:
    return bool(RE_SYNTHETIC_PI_SESSION.match(sid.strip()))


def normalize_harness_key(raw: str) -> str:
    h = str(raw or "").strip().lower()
    mapping = {
        "antigravity": "agy",
        "agy": "agy",
        "claude code": "claude",
        "claude-code": "claude",
        "claude": "claude",
        "gemini cli": "gemini",
        "gemini-cli": "gemini",
        "gemini": "gemini",
        "codex": "codex",
        "opencode": "opencode",
        "pi": "pi",
    }
    return mapping.get(h, h)


def friendly_reason_label(reason_code: str) -> str:
    rc = reason_code.strip().lower()
    mapping = {
        "policy.ambiguous": "Ambiguous match",
        "shell.glob_unresolved": "Unresolved shell glob",
        "hook.deadline_exceeded": "Inspect timeout",
        "pdf.extract_timeout": "PDF timeout",
        "pdf.suspected_encrypted": "Encrypted PDF",
        "pdf.tool_missing": "pdftotext missing",
        "pdf.ocr_unconfigured": "Scanned PDF (no OCR)",
        "pdf.page_cap": "PDF page cap",
        "archive.expansion_cap": "Archive size cap",
        "archive.member_cap": "Archive member cap",
        "archive.depth_cap": "Archive depth cap",
        "archive.encrypted": "Encrypted archive",
        "archive.unreadable": "Unreadable archive",
        "media.image_budget": "Image OCR cap",
        "media.helper_unconfigured": "Unscanned image",
        "media.helper_timeout": "OCR timeout",
        "media.helper_error": "OCR error",
        "media.pixel_cap": "Image size cap",
        "media.animated_cap": "Animated image",
        "upload.size_cap": "Upload size cap",
        "upload.unreadable": "Unreadable upload",
        "session.grounded": "Session grounded",
        "session.quarantined": "Session quarantined",
    }
    return mapping.get(rc, "")


def friendly_event_label(ev: dict[str, Any]) -> str:
    rules = [str(r) for r in (ev.get("rules") or []) if r]
    tool = str(ev.get("tool") or "").strip().lower()
    decision = str(ev.get("decision") or "").strip().lower()
    reason_code = str(ev.get("reason_code") or "").strip().lower()
    audit_only = bool(ev.get("audit_only"))

    if audit_only:
        if reason_code == "policy.ambiguous":
            return "Ambiguous match (prompt)"
        base = friendly_rule_label(rules[0]) if rules else "Prompt"
        return f"{base} (prompt)"
    if decision == "grounded" or (rules and rules[0] == "session.egress-grounded"):
        if "search" in tool:
            return "Web search grounded"
        if "fetch" in tool or "url" in tool:
            return "Web fetch grounded"
        if tool in ("shell", "bash", "run_command"):
            return "Network shell grounded"
        return "Outbound tool grounded"
    if reason_code == "policy.ambiguous":
        return "Ambiguous match"
    if decision == "incomplete" or reason_code in (
        "shell.glob_unresolved",
        "hook.deadline_exceeded",
        "pdf.extract_timeout",
        "pdf.suspected_encrypted",
        "pdf.tool_missing",
        "pdf.ocr_unconfigured",
        "pdf.page_cap",
        "archive.expansion_cap",
        "archive.member_cap",
        "archive.depth_cap",
        "archive.encrypted",
        "archive.unreadable",
        "media.image_budget",
        "media.helper_unconfigured",
        "media.helper_timeout",
        "media.helper_error",
        "media.pixel_cap",
        "media.animated_cap",
        "upload.size_cap",
        "upload.unreadable",
    ):
        rc_lbl = friendly_reason_label(reason_code)
        if rc_lbl:
            return rc_lbl
    if rules:
        return friendly_rule_label(rules[0])
    return "Policy block"


def coalesce_events(
    events: list[dict[str, Any]],
    max_groups: int = MAX_RECENT_GROUPS,
    window_seconds: int = COALESCE_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Collapse equivalent burst events (newest-first) while keeping distinct sessions/causes separate."""
    if not events:
        return []
    groups: list[dict[str, Any]] = []
    for ev in reversed(events):
        harness = str(ev.get("harness") or "Agent")
        ws = str(ev.get("workspace") or "")
        sid = str(ev.get("session_id") or "").strip()
        event_name = str(ev.get("event") or "")
        tool = str(ev.get("tool") or "")
        decision = str(ev.get("decision") or "")
        rules_list = [str(r) for r in (ev.get("rules") or []) if r]
        primary_rule = rules_list[0] if rules_list else ""
        reason_code = str(ev.get("reason_code") or "").strip()
        wid = str(ev.get("window_id") or "").strip()
        audit_only = bool(ev.get("audit_only"))
        ts_str = str(ev.get("timestamp") or "")
        ts_dt = parse_rfc3339(ts_str)
        key = (harness, ws, sid, event_name, tool, decision, primary_rule, reason_code, wid, audit_only)

        matched = None
        for g in groups:
            if g["_key"] != key:
                continue
            g_ts = g.get("_ts")
            if g_ts is not None and ts_dt is not None:
                if abs((g_ts - ts_dt).total_seconds()) > window_seconds:
                    continue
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
                "_ts": ts_dt,
                "id": str(ev.get("id") or "").strip(),
                "timestamp": ts_str,
                "harness": harness,
                "workspace": ws,
                "session_id": sid,
                "event": event_name,
                "tool": tool,
                "decision": decision,
                "label": friendly_event_label(ev),
                "rules": rules_list,
                "reason_code": reason_code,
                "cmd_base": str(ev.get("cmd_base") or "").strip(),
                "target_ext": str(ev.get("target_ext") or "").strip(),
                "target_bytes": ev.get("target_bytes") if isinstance(ev.get("target_bytes"), int) else None,
                "elapsed_ms": ev.get("elapsed_ms") if isinstance(ev.get("elapsed_ms"), int) else None,
                "summary": str(ev.get("summary") or "").strip(),
                "audit_only": audit_only,
                "urgency": str(ev.get("urgency") or "normal"),
                "window_id": wid,
                "count": 1,
            }
        )
    for g in groups:
        g.pop("_key", None)
        g.pop("_ts", None)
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

    Never unlocks the session and never passes an auto-prompt. Rejects synthetic fallback IDs
    and any session ID that does not match a strict alphanumeric-leading allowlist.
    """
    sid = session_id.strip()
    if not RE_SAFE_SESSION_ID.match(sid) or is_synthetic_session_id(sid):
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


def investigation_choices(
    probe: dict[str, Any], source_harness: str, target: list[str],
) -> list[tuple[str, list[str]]]:
    """Offer installed investigators, keeping the CLI's preferred choice first."""
    if not target:
        return []
    available = list(probe.get("available") or [])
    names = probe.get("display_names") or {}
    preferred = probe.get("default_harness")
    choices = []
    if preferred == "custom":
        # Omitting --harness is how the CLI selects the configured command.
        label = probe.get("default_display") or "Custom Command"
        choices.append((truncate_label(f"Custom · {label}", 60), target))
    elif probe.get("configured_harness", "auto") == "auto":
        source = normalize_harness_key(source_harness)
        if source in available:
            preferred = source
    if preferred in available:
        available.remove(preferred)
        available.insert(0, preferred)
    for harness in available:
        label = truncate_label(names.get(harness) or harness, 60)
        choices.append((label, [*target, "--harness", harness]))
    return choices


def open_investigate_in_terminal(eg_bin: str, extra_args: list[str]) -> bool:
    """Launch `egress-guard investigate ...` inside the user's terminal from a neutral directory."""
    term_bin = resolve_terminal()
    if not term_bin:
        return False
    abs_bin = find_user_binary(eg_bin) or eg_bin
    home_dir = str(pathlib.Path.home())
    full_argv = build_terminal_argv(term_bin, [abs_bin, "investigate", *extra_args], home_dir)
    env = os.environ.copy()
    env["PATH"] = augmented_path()
    try:
        subprocess.Popen(
            full_argv,
            cwd=home_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except Exception:
        return False


def build_shareable_diagnostic_text(eg_bin: str, ev: dict[str, Any]) -> str:
    """Return strictly sanitized fixed-vocabulary diagnostic JSON via Go CLI (or safe local fallback)."""
    ev_id = str(ev.get("id") or "").strip()
    if ev_id:
        try:
            res = subprocess.run(
                [eg_bin, "investigate", "--event-id", ev_id, "--print-diagnostic"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass

    fallback: dict[str, Any] = {
        "timestamp": str(ev.get("timestamp") or ""),
        "harness": str(ev.get("harness") or ""),
        "event": str(ev.get("event") or ""),
        "decision": str(ev.get("decision") or ""),
    }
    if ev.get("tool"):
        fallback["tool"] = str(ev["tool"])
    if ev.get("rules"):
        fallback["rules"] = [str(r) for r in ev["rules"] if r]
    if ev.get("reason_code"):
        fallback["reason_code"] = str(ev["reason_code"])
    if ev.get("cmd_base"):
        fallback["cmd_base"] = str(ev["cmd_base"])
    if ev.get("target_ext"):
        fallback["target_ext"] = str(ev["target_ext"])
    if isinstance(ev.get("target_bytes"), int):
        fallback["target_bytes"] = ev["target_bytes"]
    if isinstance(ev.get("elapsed_ms"), int):
        fallback["elapsed_ms"] = ev["elapsed_ms"]
    if ev.get("summary"):
        fallback["explanation"] = sanitize_menu_text(str(ev["summary"]))
    return json.dumps(fallback, indent=2)


def copy_to_clipboard(text: str, Gtk: Any = None, Gdk: Any = None) -> bool:
    """Copy sanitized diagnostic text using the active display backend's clipboard helper or GTK fallback."""
    payload = text.encode("utf-8")
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        try:
            res = subprocess.run(
                ["wl-copy"],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass
    if shutil.which("xclip"):
        try:
            res = subprocess.run(
                ["xclip", "-selection", "clipboard"],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass
    if shutil.which("xsel"):
        try:
            res = subprocess.run(
                ["xsel", "--clipboard", "--input"],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass
    if Gtk is not None and Gdk is not None:
        try:
            cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            cb.set_text(text, -1)
            cb.store()
            return True
        except Exception:
            pass
    return False


def build_event_submenu_model(
    ev: dict[str, Any],
    snap: dict[str, Any],
    term_bin: str | None,
) -> dict[str, Any]:
    """Build a pure, headless-testable submenu structure for a coalesced recent event."""
    summary = str(ev.get("summary") or "").strip()
    if not summary:
        summary = f"{ev.get('label', 'Policy block')} in {ev.get('harness', 'Agent')}"
    summary_lines = wrap_menu_lines(summary, width=60, max_lines=2)

    meta_lines: list[str] = []
    rules = [str(r) for r in (ev.get("rules") or []) if r]
    if rules:
        meta_lines.append(truncate_label(f"Rule     {', '.join(rules[:2])}", 64))
    rc = str(ev.get("reason_code") or "").strip()
    if rc and rc != "policy.block":
        meta_lines.append(truncate_label(f"Cause    {rc}", 64))

    ctx_parts: list[str] = []
    if ev.get("cmd_base"):
        ctx_parts.append(str(ev["cmd_base"]))
    if ev.get("target_ext"):
        ctx_parts.append(str(ev["target_ext"]))
    size_str = format_bytes_compact(ev.get("target_bytes"))
    if size_str:
        ctx_parts.append(size_str)
    if isinstance(ev.get("elapsed_ms"), int):
        ctx_parts.append(f"{ev['elapsed_ms']}ms")
    if ctx_parts:
        meta_lines.append(truncate_label(f"Context  {' · '.join(ctx_parts)}", 64))

    sid = str(ev.get("session_id") or "").strip()
    if sid:
        meta_lines.append(truncate_label(f"Session  {short_session_tag(sid)}", 64))

    ev_id = str(ev.get("id") or "").strip()
    if int(ev.get("count") or 1) > 1:
        meta_lines.append(f"Latest of {int(ev['count'])} blocks")
    choices = investigation_choices(
        snap.get("investigate_probe") or {}, str(ev.get("harness") or ""),
        ["--event-id", ev_id] if ev_id and term_bin else [],
    )

    wid = str(ev.get("window_id") or "").strip()
    live_windows = snap.get("live_windows") or {}
    win_meta = live_windows.get(wid) if wid else None
    nav_action: dict[str, Any] | None = None
    if win_meta is not None:
        ws_lbl = str(win_meta.get("workspace_label") or "Window")
        nav_action = {"kind": "jump", "label": truncate_label(f"Jump to Window · {ws_lbl}", 60), "wid": wid, "meta": win_meta}
    elif term_bin and sid and build_session_resume_argv(str(ev.get("harness") or ""), sid):
        nav_action = {
            "kind": "open_session",
            "label": "Open Session in Terminal",
            "harness": str(ev.get("harness") or ""),
            "sid": sid,
        }

    return {
        "summary_lines": summary_lines,
        "meta_lines": meta_lines,
        "investigate": choices,
        "nav": nav_action,
    }


def compute_snapshot(eg_bin: str, now: dt.datetime | None = None, *, resolve_windows: bool = True) -> dict[str, Any]:
    now = now or dt.datetime.now(dt.timezone.utc)
    ok_lock, locked = run_cli_json(eg_bin, ["unlock", "--json"])
    ok_ev, raw_events = run_cli_json(eg_bin, ["events", "--json", "-n", str(EVENTS_TAIL_LIMIT)])
    ok_pause, pause_obj = run_cli_json_obj(eg_bin, ["pause", "--status", "--json"])
    ok_probe, probe_obj = run_cli_json_obj(eg_bin, ["investigate", "--probe", "--json"])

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
    # Silent audit-only events (e.g. blocked user prompts) stay in recent history
    # without turning the tray icon red.
    recent_alert = False
    alert_expires_in: int | None = None
    for ev in reversed(raw_events):
        if ev.get("audit_only"):
            continue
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
        "investigate_probe": probe_obj if ok_probe else {},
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
    # Verify unsafe and synthetic session IDs are rejected by terminal launcher builder.
    for bad_sid in ("", "--dangerously-skip-permissions", "-e", "ses;id", "../etc/passwd", "pid-12345", "pi-98765"):
        if build_session_resume_argv("pi", bad_sid) is not None or build_session_resume_argv("opencode", bad_sid) is not None:
            print(f"FAIL: unsafe or synthetic session_id accepted: {bad_sid!r}", file=sys.stderr)
            return 1
    if build_session_resume_argv("cursor", "valid-123") is not None:
        print("FAIL: IDE-only harness unexpectedly built CLI argv", file=sys.stderr)
        return 1

    # Verify coalesce_events keeps distinct sessions and reason_codes separate and preserves newest ID/rule order.
    sample_events = [
        {
            "id": "aaa111",
            "timestamp": "2026-04-12T10:00:00Z",
            "harness": "Codex",
            "workspace": "proj",
            "session_id": "ses-1",
            "event": "PreToolUse",
            "tool": "Bash",
            "decision": "incomplete",
            "rules": ["media.incomplete", "z.extra"],
            "reason_code": "archive.expansion_cap",
            "summary": "Archive exceeded 16 MiB cap.",
        },
        {
            "id": "bbb222",
            "timestamp": "2026-04-12T10:01:00Z",
            "harness": "Codex",
            "workspace": "proj",
            "session_id": "ses-1",
            "event": "PreToolUse",
            "tool": "Bash",
            "decision": "incomplete",
            "rules": ["media.incomplete", "z.extra"],
            "reason_code": "archive.expansion_cap",
            "summary": "Archive exceeded 16 MiB cap (newer).",
        },
        {
            "id": "ccc333",
            "timestamp": "2026-04-12T10:01:30Z",
            "harness": "Codex",
            "workspace": "proj",
            "session_id": "ses-2",
            "event": "PreToolUse",
            "tool": "Bash",
            "decision": "incomplete",
            "rules": ["media.incomplete"],
            "reason_code": "pdf.extract_timeout",
            "summary": "PDF extraction timed out.",
        },
    ]
    grouped = coalesce_events(sample_events, max_groups=4)
    if len(grouped) != 2 or grouped[0]["id"] != "ccc333" or grouped[1]["id"] != "bbb222" or grouped[1]["count"] != 2:
        print(f"FAIL: unexpected coalesce_events result: {grouped}", file=sys.stderr)
        return 1
    if grouped[1]["rules"] != ["media.incomplete", "z.extra"]:
        print(f"FAIL: coalesce_events did not preserve rule order: {grouped[1]['rules']}", file=sys.stderr)
        return 1

    # Long names must not push a repeated block's cause, count, or age off the row.
    row = activity_label({**grouped[1], "workspace": "test\n" + "x" * 120}, "Archive limit", "2m", suffix=" ×2")
    if len(row) > MAX_MENU_LINE_CHARS or "\n" in row or not row.endswith("Archive limit ×2 · 2m"):
        print(f"FAIL: unexpected recent block label: {row}", file=sys.stderr)
        return 1

    # Verify new sanitized reason codes map cleanly in tray labels.
    if friendly_event_label({"decision": "deny", "rules": ["secret.generic-password"], "reason_code": "policy.ambiguous"}) != "Ambiguous match":
        print("FAIL: policy.ambiguous tray label mismatch", file=sys.stderr)
        return 1
    if friendly_event_label({"decision": "deny", "rules": ["shell.glob_unresolved"], "reason_code": "shell.glob_unresolved"}) != "Unresolved shell glob":
        print("FAIL: shell.glob_unresolved tray label mismatch", file=sys.stderr)
        return 1

    # Explicit selection must preserve the incident source and override the launcher only.
    mock_probe = {
        "configured_harness": "auto",
        "available": ["agy", "codex"],
        "display_names": {"agy": "Antigravity", "codex": "Codex"},
        "default_harness": "agy",
    }
    target = ["--session-id", "ses-1", "--source-harness", "codex"]
    expected = [("Antigravity", [*target, "--harness", "agy"]), ("Codex", [*target, "--harness", "codex"])]
    configured = {**mock_probe, "configured_harness": "agy"}
    if investigation_choices(configured, "Codex", target) != expected:
        print("FAIL: configured investigator should come first without hiding other choices", file=sys.stderr)
        return 1
    missing = {**mock_probe, "configured_harness": "claude", "default_harness": ""}
    if investigation_choices(missing, "Codex", target) != expected:
        print("FAIL: missing configured investigator hid installed choices", file=sys.stderr)
        return 1
    custom = {**mock_probe, "default_harness": "custom", "default_display": "launcher"}
    if investigation_choices(custom, "Codex", target) != [("Custom · launcher", target), *expected]:
        print("FAIL: unexpected custom investigator choices", file=sys.stderr)
        return 1
    if investigation_choices({}, "Codex", target) or investigation_choices(mock_probe, "Codex", []):
        print("FAIL: investigation requires an available launcher and an explicit target", file=sys.stderr)
        return 1

    # Verify submenu model stays bounded on hostile long/control-char strings.
    model = build_event_submenu_model(
        {
            **grouped[1],
            "summary": "Bad\n\ttext " + ("X" * 200),
            "rules": ["file.dotenv"],
        },
        {"investigate_probe": mock_probe, "live_windows": {}},
        "/usr/bin/xterm",
    )
    if model["investigate"] != [
        ("Codex", ["--event-id", "bbb222", "--harness", "codex"]),
        ("Antigravity", ["--event-id", "bbb222", "--harness", "agy"]),
    ]:
        print(f"FAIL: unexpected submenu model: {model}", file=sys.stderr)
        return 1
    if any("\n" in ln or len(ln) > 64 for ln in model["summary_lines"]):
        print(f"FAIL: unbounded submenu summary lines: {model['summary_lines']}", file=sys.stderr)
        return 1

    ok_probe, probe_obj = run_cli_json_obj(eg_bin, ["investigate", "--probe", "--json"])
    if not ok_probe or "available" not in probe_obj:
        print(f"FAIL: investigate --probe --json failed: {probe_obj}", file=sys.stderr)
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
        gi.require_version("Gdk", "3.0")
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk

        self.Gtk = Gtk
        self.Gdk = Gdk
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

        self._add_insensitive(sub, truncate_label(rec.get("summary") or "Policy lock", 60))
        sub.append(Gtk.SeparatorMenuItem())

        # Focus the live window, or open the session in a terminal if closed.
        if win_meta is not None:
            ws_lbl = str(win_meta.get("workspace_label") or "Window")
            jump_item = Gtk.MenuItem(label=truncate_label(f"Jump to Window · {ws_lbl}", 60))
            jump_item.connect("activate", lambda _w, w=wid, m=win_meta, k=wm_kind: focus_resolved_window(k, w, m))
            sub.append(jump_item)
        elif term_bin and build_session_resume_argv(harness_key, sid, cwd):
            open_label = "Open Session in Terminal" if mode == "grounded" else "Inspect in Terminal (Quarantined)"
            open_item = Gtk.MenuItem(label=open_label)
            open_item.connect("activate", lambda _w, h=harness_key, s=sid, d=cwd: open_session_in_terminal(h, s, d))
            sub.append(open_item)
        else:
            self._add_insensitive(sub, "Window unavailable")

        if term_bin and sid:
            target = ["--session-id", sid]
            if harness_key:
                target += ["--source-harness", harness_key]
            choices = investigation_choices(self.snapshot["investigate_probe"], harness_key, target)
            self._append_investigators(sub, choices)

        sub.append(Gtk.SeparatorMenuItem())

        if mode == "grounded":
            unlock_item = Gtk.MenuItem(label="Unlock Egress")
            unlock_item.connect("activate", lambda _w, s=sid, h=harness_key: self._do_unlock_scoped(s, h, "grounded"))
            sub.append(unlock_item)
        else:
            clear_item = Gtk.MenuItem(label="Clear Quarantine")
            clear_item.connect("activate", lambda _w, s=sid, h=harness_key: self._do_unlock_scoped(s, h, "quarantined"))
            sub.append(clear_item)

        sub.append(Gtk.SeparatorMenuItem())

        # Compact sanitized details footer (never displays raw cwd or secrets).
        self._add_insensitive(sub, truncate_label(f"Session   {short_session_tag(sid)}", 64))
        if rule_ids:
            self._add_insensitive(sub, truncate_label(f"Rule      {', '.join(rule_ids[:2])}", 64))

        row.set_submenu(sub)
        return row

    def _build_event_item(self, ev: dict[str, Any], now: dt.datetime, term_bin: str | None) -> Any:
        Gtk = self.Gtk
        reason = str(ev.get("label") or "Policy block")
        if ev.get("urgency") == "critical":
            reason = "Critical · " + reason
        count = int(ev.get("count") or 1)
        age = compact_age(str(ev.get("timestamp") or ""), now)
        label = activity_label(ev, reason, age, suffix=f" ×{count}" if count > 1 else "")
        row = Gtk.MenuItem(label=label)

        model = build_event_submenu_model(ev, self.snapshot, term_bin)
        sub = Gtk.Menu()
        for ln in model["summary_lines"]:
            self._add_insensitive(sub, ln)
        if model["meta_lines"]:
            sub.append(Gtk.SeparatorMenuItem())
            for ln in model["meta_lines"]:
                self._add_insensitive(sub, ln)

        sub.append(Gtk.SeparatorMenuItem())
        if ev.get("id"):
            self._append_investigators(sub, model["investigate"])
        else:
            self._add_insensitive(sub, "Investigate unavailable (legacy event)")

        nav = model["nav"]
        if nav is not None:
            if nav["kind"] == "jump":
                wm_kind = self.snapshot["wm_kind"]
                jump_item = Gtk.MenuItem(label=nav["label"])
                jump_item.connect(
                    "activate",
                    lambda _w, w=nav["wid"], m=nav["meta"], k=wm_kind: focus_resolved_window(k, w, m),
                )
                sub.append(jump_item)
            elif nav["kind"] == "open_session":
                open_item = Gtk.MenuItem(label=nav["label"])
                open_item.connect(
                    "activate",
                    lambda _w, h=nav["harness"], s=nav["sid"]: open_session_in_terminal(h, s),
                )
                sub.append(open_item)

        copy_item = Gtk.MenuItem(label="Copy Diagnostic Summary")
        copy_item.connect(
            "activate",
            lambda _w, e=ev: copy_to_clipboard(build_shareable_diagnostic_text(self.eg_bin, e), self.Gtk, self.Gdk),
        )
        sub.append(copy_item)

        row.set_submenu(sub)
        return row

    def _submenu(self, menu: Any, label: str) -> Any:
        row = self.Gtk.MenuItem(label=label)
        sub = self.Gtk.Menu()
        row.set_submenu(sub)
        menu.append(row)
        return sub

    def _append_investigators(self, menu: Any, choices: list[tuple[str, list[str]]]) -> None:
        if not choices:
            self._add_insensitive(menu, "Investigate unavailable (no terminal/harness)")
            return
        sub = self._submenu(menu, "Investigate with")
        for label, args in choices:
            item = self.Gtk.MenuItem(label=label)
            item.connect("activate", lambda _w, argv=args: open_investigate_in_terminal(self.eg_bin, argv))
            sub.append(item)

    def _append_sessions(self, menu: Any, now: dt.datetime, term_bin: str | None) -> None:
        locks = self.snapshot["locked"]
        # The snapshot orders quarantines first, then the newest grounded sessions.
        rows = []
        for rec in locks[:MAX_LOCKED_ROWS]:
            mode = "Quarantined" if rec.get("mode") == "quarantined" else "Grounded"
            rules = rec.get("rule_ids") or []
            reason = f"{mode} · {friendly_rule_label(rules[0])}" if rules else mode
            age = compact_age(str(rec.get("locked_at") or ""), now)
            rows.append((activity_label(rec, reason, age), rec, reason, age))

        # Disambiguate only rows that look alike after truncation.
        counts = Counter(row[0] for row in rows)
        target = menu
        for index, (label, rec, reason, age) in enumerate(rows):
            if index == MAX_INLINE_LOCKS:
                target = self._submenu(menu, f"More Locked Sessions ({len(locks) - index})")
            if counts[label] > 1:
                tag = short_session_tag(str(rec.get("session_id") or ""))
                label = activity_label(rec, reason, age, suffix=f" · #{sanitize_menu_text(tag)}")
            target.append(self._build_session_item(rec, label, term_bin))
        if len(locks) > len(rows):
            self._add_insensitive(target, f"{len(locks) - len(rows)} more · see egress-guard unlock")

    def _build_menu(self) -> Any:
        Gtk = self.Gtk
        menu = Gtk.Menu()
        snap = self.snapshot
        now = dt.datetime.now(dt.timezone.utc)
        term_bin = resolve_terminal()

        status = snap["summary"]
        if snap["ok"] and snap["paused"]:
            if not snap["pause_expires_at"]:
                status = "Paused"
            status += " · Git active"
        elif snap["ok"] and snap["state"] == "alert":
            status = "Recent block"
        self._add_insensitive(menu, f"Egress Guard · {status}")
        if snap["ok"]:
            if snap["paused"]:
                resume = Gtk.MenuItem(label="Resume Protection")
                resume.connect("activate", lambda _w: self._do_resume())
                menu.append(resume)
            else:
                pause = self._submenu(menu, "Pause Protection")
                for label, duration in (("15 minutes", "15m"), ("1 hour", "1h"), ("Until resumed", "")):
                    if not duration:
                        pause.append(Gtk.SeparatorMenuItem())
                    item = Gtk.MenuItem(label=label)
                    item.connect("activate", lambda _w, d=duration: self._do_pause(d))
                    pause.append(item)

        if snap["ok"] and snap["locked"]:
            menu.append(Gtk.SeparatorMenuItem())
            self._add_insensitive(menu, "LOCKED SESSIONS")
            self._append_sessions(menu, now, term_bin)
        if snap["events"]:
            menu.append(Gtk.SeparatorMenuItem())
            self._add_insensitive(menu, "RECENT BLOCKS")
            for ev in snap["events"]:
                menu.append(self._build_event_item(ev, now, term_bin))
            clear = Gtk.MenuItem(label="Clear All Alerts")
            clear.connect("activate", lambda _w: self._do_clear_events())
            menu.append(clear)

        menu.append(Gtk.SeparatorMenuItem())
        more = self._submenu(menu, "More")
        refresh = Gtk.MenuItem(label="Refresh")
        refresh.connect("activate", lambda _w: self.refresh_now())
        more.append(refresh)
        more.append(Gtk.SeparatorMenuItem())
        quit_item = Gtk.MenuItem(label="Quit Applet")
        quit_item.connect("activate", lambda _w: Gtk.main_quit())
        more.append(quit_item)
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
