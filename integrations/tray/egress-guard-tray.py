#!/usr/bin/env python3
"""Portable Linux system tray applet for egress-guard.

Displays a lightweight 3-state shield icon in the desktop system tray:
  - Armed (slate/teal): active with 0 locked sessions and no recent blocks
  - Locked (amber):     1+ session is egress-grounded or quarantined
  - Alert (red):        block or retry-loop escalation within the last 5 minutes

Supports both Linux tray protocols automatically:
  - Wayland / modern DEs (KDE, GNOME, Sway, Hyprland/Waybar): AyatanaAppIndicator3 / AppIndicator3 (SNI)
  - X11 window managers (i3bar, XFCE, Polybar, awesome, bspwm): Gtk.StatusIcon (XEmbed)

Security & design guarantees:
  - Read-only/unlock UI layered strictly on `egress-guard unlock --json` and `events --json`.
  - Never reads `pii-private.toml`, transcripts, or raw secrets.
  - Intentionally omits any global "Disable egress-guard" toggle (use per-session Unlock
    or explicit `EGRESS_GUARD_DISABLED=1 <harness>` instead).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
from typing import Any

ALERT_WINDOW_SECONDS = 300

ICON_SVGS: dict[str, bytes] = {
    "ok": (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">'
        b'<path d="M12 2.2L4.2 5.4v5.7c0 5.1 3.3 9.7 7.8 10.9 4.5-1.2 7.8-5.8 7.8-10.9V5.4L12 2.2z" '
        b'fill="#1e293b" stroke="#94a3b8" stroke-width="1.8" stroke-linejoin="round"/>'
        b'<path d="M8.6 12.1l2.3 2.3 4.7-4.8" fill="none" stroke="#34d399" '
        b'stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>'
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


def media_socket_warm() -> bool:
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return (pathlib.Path(runtime) / "egress-guard/media.sock").exists()


def run_cli_json(eg_bin: str, args: list[str]) -> list[dict[str, Any]]:
    try:
        res = subprocess.run(
            [eg_bin, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        parsed = json.loads(res.stdout)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def run_cli_action(eg_bin: str, args: list[str]) -> bool:
    try:
        res = subprocess.run(
            [eg_bin, *args],
            capture_output=True,
            text=True,
            timeout=5,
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


def relative_age(ts: str, now: dt.datetime) -> str:
    parsed = parse_rfc3339(ts)
    if parsed is None:
        return ""
    secs = max(0, int((now - parsed).total_seconds()))
    if secs < 60:
        return f"{secs}s ago"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def short_id(sid: str) -> str:
    s = sid.strip()
    if len(s) <= 14:
        return s
    return s[:12] + "…"


def truncate(text: str, limit: int = 56) -> str:
    t = " ".join(str(text).split())
    if len(t) <= limit:
        return t
    return t[: limit - 1] + "…"


def compute_snapshot(eg_bin: str, now: dt.datetime | None = None) -> dict[str, Any]:
    now = now or dt.datetime.now(dt.timezone.utc)
    locked = run_cli_json(eg_bin, ["unlock", "--json"])
    events = run_cli_json(eg_bin, ["events", "--json", "-n", "6"])

    recent_alert = False
    for ev in events:
        parsed = parse_rfc3339(str(ev.get("timestamp", "")))
        if parsed is not None and (now - parsed).total_seconds() <= ALERT_WINDOW_SECONDS:
            recent_alert = True
            break

    grounded_n = sum(1 for r in locked if r.get("mode") == "grounded")
    quarantined_n = sum(1 for r in locked if r.get("mode") == "quarantined")

    if recent_alert:
        state = "alert"
    elif locked:
        state = "locked"
    else:
        state = "ok"

    parts: list[str] = []
    if grounded_n:
        parts.append(f"{grounded_n} grounded")
    if quarantined_n:
        parts.append(f"{quarantined_n} quarantined")
    if recent_alert:
        parts.append("recent block")
    summary = ", ".join(parts) if parts else "Armed"

    return {
        "state": state,
        "summary": summary,
        "grounded_count": grounded_n,
        "quarantined_count": quarantined_n,
        "media_warm": media_socket_warm(),
        "locked": locked,
        "events": list(reversed(events[-5:])),
    }


def focus_window_id(window_id: str) -> bool:
    wid = str(window_id).strip()
    if not wid.isdigit() or wid == "0":
        return False
    if shutil.which("i3-msg"):
        res = subprocess.run(
            ["i3-msg", f"[id={wid}]", "focus"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            return True
    if shutil.which("swaymsg"):
        res = subprocess.run(
            ["swaymsg", f"[con_id={wid}]", "focus"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            return True
    if shutil.which("wmctrl"):
        res = subprocess.run(
            ["wmctrl", "-i", "-a", hex(int(wid))],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            return True
    if shutil.which("xdotool"):
        res = subprocess.run(
            ["xdotool", "windowactivate", wid],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return res.returncode == 0
    return False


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
            mod = __import__(f"gi.repository.{mod_name}", fromlist=[mod_name])
            return mod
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

    # Auto selection: prefer SNI on Wayland (when available); prefer native XEmbed on X11 (e.g., i3bar).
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

    snap = compute_snapshot(eg_bin)
    if snap["state"] not in ("ok", "locked", "alert"):
        print(f"FAIL: unexpected state {snap['state']}", file=sys.stderr)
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
        GLib.timeout_add_seconds(30, self._on_periodic_tick)

    def _add_insensitive(self, menu: Any, label: str) -> None:
        item = self.Gtk.MenuItem(label=label)
        item.set_sensitive(False)
        menu.append(item)

    def _build_menu(self) -> Any:
        Gtk = self.Gtk
        menu = Gtk.Menu()
        snap = self.snapshot
        now = dt.datetime.now(dt.timezone.utc)

        ocr_tag = " · OCR warm" if snap["media_warm"] else ""
        self._add_insensitive(menu, f"egress-guard · {snap['summary']}{ocr_tag}")
        menu.append(Gtk.SeparatorMenuItem())

        locked = snap["locked"]
        if locked:
            self._add_insensitive(menu, f"Locked Sessions ({len(locked)})")
            for rec in locked[:10]:
                mode = str(rec.get("mode", "locked"))
                harness = str(rec.get("harness", "?"))
                sid = str(rec.get("session_id", ""))
                ws = str(rec.get("workspace") or "")
                reason = str(rec.get("reason", ""))
                raw_rules = str(rec.get("rules", "")).removeprefix("Blocked by egress-guard: ")
                rules = truncate(raw_rules, 48)
                loc = f" {ws}" if ws else ""
                bullet = "●" if mode == "grounded" else "◆"
                parent = Gtk.MenuItem(label=f"{bullet} [{harness}]{loc} {short_id(sid)} ({mode})")

                sub = Gtk.Menu()
                self._add_insensitive(sub, f"Reason: {reason}")
                if rules:
                    self._add_insensitive(sub, f"Rules: {rules}")
                sub.append(Gtk.SeparatorMenuItem())
                unlock_label = (
                    "Unlock Session (re-enable egress)"
                    if mode == "grounded"
                    else "Clear Quarantine (/new still recommended)"
                )
                unlock_item = Gtk.MenuItem(label=unlock_label)
                unlock_item.connect("activate", lambda _w, s=sid: self._do_unlock(s))
                sub.append(unlock_item)
                parent.set_submenu(sub)
                menu.append(parent)

            unlock_all = Gtk.MenuItem(label=f"Unlock All ({len(locked)})")
            unlock_all.connect("activate", lambda _w: self._do_unlock_all())
            menu.append(unlock_all)
        else:
            self._add_insensitive(menu, "No locked sessions")

        menu.append(Gtk.SeparatorMenuItem())

        events = snap["events"]
        if events:
            self._add_insensitive(menu, f"Recent Blocks ({len(events)})")
            for ev in events:
                age = relative_age(str(ev.get("timestamp", "")), now)
                harness = str(ev.get("harness", "?"))
                tool = str(ev.get("tool") or ev.get("event") or "")
                rules_list = ev.get("rules") or []
                rule_txt = truncate(", ".join(str(r) for r in rules_list), 32)
                urg = " [CRITICAL]" if ev.get("urgency") == "critical" else ""
                wid = str(ev.get("window_id") or "").strip()
                prefix = f"{age} · " if age else ""
                item = Gtk.MenuItem(label=f"{prefix}{harness} · {tool} · {rule_txt}{urg}")
                if wid.isdigit() and wid != "0":
                    item.connect("activate", lambda _w, w=wid: focus_window_id(w))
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
        tooltip = f"egress-guard — {self.snapshot['summary']}"
        if self.snapshot["media_warm"]:
            tooltip += " (OCR warm)"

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

    def _on_popup_menu(self, icon: Any, button: int, activate_time: int) -> None:
        self.refresh_now()
        self.menu.popup(None, None, self.Gtk.StatusIcon.position_menu, icon, button, activate_time)

    def _on_activate(self, icon: Any) -> None:
        self.refresh_now()
        self.menu.popup(None, None, self.Gtk.StatusIcon.position_menu, icon, 0, self.Gtk.get_current_event_time())

    def _do_unlock(self, sid: str) -> None:
        run_cli_action(self.eg_bin, ["unlock", sid])
        self.refresh_now()

    def _do_unlock_all(self) -> None:
        run_cli_action(self.eg_bin, ["unlock", "--all"])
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

    def _on_periodic_tick(self) -> bool:
        self._sync_monitors()
        self.refresh_now()
        return True

    def refresh_now(self) -> None:
        self.snapshot = compute_snapshot(self.eg_bin)
        self.menu = self._build_menu()
        self._apply_visual_state()

    def run(self) -> int:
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
