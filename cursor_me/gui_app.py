"""Modern zero-CMD desktop control window for cursor.me (Tkinter + ttk dark theme)."""

from __future__ import annotations

import threading
import time
import tkinter as tk
from tkinter import ttk
from typing import Callable

from PIL import Image, ImageDraw, ImageTk

from .config import APP_NAME, APP_VERSION
from .cursor_skin import (
    CURSOR_DANGER,
    CURSOR_GOOD,
    CURSOR_HEALING,
    CURSOR_IDLE_NET,
    CURSOR_LOCKDOWN,
    CURSOR_OFFLINE,
    CURSOR_SCANNING,
    render_cursor_frame,
)
from .friendly import (
    friendly_alert_hint,
    friendly_device_name,
    friendly_device_status,
    friendly_verdict,
    summarize_apps,
)
from .models import MonitorSnapshot, ThreatLevel

_BG = "#0F1016"
_CARD = "#171923"
_CARD_ALT = "#1D202C"
_BORDER = "#2A2E3E"
_FG = "#EDF0F5"
_MUTED = "#8B94A5"
_RED = "#E62429"
_RED_BRIGHT = "#FF3B4F"
_GOLD = "#F5C518"
_BLUE = "#4285F4"
_GREEN = "#39D353"
_ORANGE = "#FF8C00"


def _render_stock_preview(size: int = 32) -> Image.Image:
    """Clean arrow preview for the Home card when offline."""
    return render_cursor_frame(CURSOR_OFFLINE, 0, size=size, style="comet")


class CursorMeDesktopApp:
    """Sleek frosted-style desktop control window replacing CMD for everyday use."""

    def __init__(
        self,
        get_snapshot: Callable[[], MonitorSnapshot],
        on_crawl: Callable[[], object],
        on_heal: Callable[[], object],
        on_trust: Callable[[], object],
        on_joke: Callable[[], str],
        on_toggle_lockdown: Callable[[], object],
        on_toggle_cursor_glow: Callable[[], bool],
        on_toggle_overlay: Callable[[], bool],
        on_toggle_animate: Callable[[], bool],
        on_toggle_mute: Callable[[], bool],
        get_prefs: Callable[[], dict[str, bool]],
        on_quit: Callable[[], None],
        start_hidden: bool = False,
    ) -> None:
        self._get_snapshot = get_snapshot
        self._on_crawl = on_crawl
        self._on_heal = on_heal
        self._on_trust = on_trust
        self._on_joke = on_joke
        self._on_toggle_lockdown = on_toggle_lockdown
        self._on_toggle_cursor_glow = on_toggle_cursor_glow
        self._on_toggle_overlay = on_toggle_overlay
        self._on_toggle_animate = on_toggle_animate
        self._on_toggle_mute = on_toggle_mute
        self._get_prefs = get_prefs
        self._on_quit = on_quit
        self._start_hidden = start_hidden

        self._root: tk.Tk | None = None
        self._visible = not start_hidden
        self._closed = False
        self._active_tab = "home"
        self._preview_cache: dict[str, ImageTk.PhotoImage] = {}

    def show(self) -> None:
        if self._root is None:
            return
        try:
            self._root.after(0, self._show_on_tk)
        except Exception:
            pass

    def hide(self) -> None:
        if self._root is None:
            return
        try:
            self._root.after(0, self._hide_on_tk)
        except Exception:
            pass

    def toggle_visible(self) -> None:
        if self._visible:
            self.hide()
        else:
            self.show()

    def is_visible(self) -> bool:
        return self._visible

    def quit(self) -> None:
        self._closed = True
        if self._root is not None:
            try:
                self._root.after(0, self._root.quit)
            except Exception:
                pass

    def _show_on_tk(self) -> None:
        if self._root is None:
            return
        self._root.deiconify()
        self._root.lift()
        try:
            self._root.focus_force()
        except Exception:
            pass
        self._visible = True

    def _hide_on_tk(self) -> None:
        if self._root is None:
            return
        self._root.withdraw()
        self._visible = False

    def _build_cursor_preview(self, state_key: str) -> ImageTk.PhotoImage:
        key = state_key or CURSOR_OFFLINE
        if key in self._preview_cache:
            return self._preview_cache[key]
        if key == CURSOR_OFFLINE:
            base = _render_stock_preview(32)
        else:
            base = render_cursor_frame(key, 3, size=32)
        # Crop tightly around the arrow (top-left 22x26) & zoom cleanly so it fills the preview box
        cropped = base.crop((0, 0, 22, 26)).resize((56, 66), Image.Resampling.NEAREST)
        canvas_img = Image.new("RGBA", (76, 76), (16, 17, 24, 255))
        ImageDraw.Draw(canvas_img).rounded_rectangle((1, 1, 74, 74), radius=12, outline=(42, 46, 62, 255), width=2)
        canvas_img.alpha_composite(cropped, (14, 6))
        photo = ImageTk.PhotoImage(canvas_img)
        self._preview_cache[key] = photo
        return photo

    def run_blocking(self, stop_flag: Callable[[], bool]) -> None:
        root = tk.Tk()
        self._root = root
        root.title(f"{APP_NAME} — Living Cursor Security")
        root.geometry("760x520")
        root.minsize(680, 460)
        root.configure(bg=_BG)
        root.protocol("WM_DELETE_WINDOW", self._hide_on_tk)

        # Try setting dark window icon
        try:
            from .icon import render_cursor_me_frame
            ico = ImageTk.PhotoImage(render_cursor_me_frame(ThreatLevel.CHILL, 0, size=32))
            root.iconphoto(True, ico)
            self._win_icon = ico
        except Exception:
            pass

        style = ttk.Style(root)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TFrame", background=_BG)
        style.configure("Card.TFrame", background=_CARD)

        # --- Top Header ---
        header = tk.Frame(root, bg=_CARD, padx=16, pady=12, highlightbackground=_BORDER, highlightthickness=1)
        header.pack(fill="x")

        brand_row = tk.Frame(header, bg=_CARD)
        brand_row.pack(fill="x")

        brand_lbl = tk.Frame(brand_row, bg=_CARD)
        brand_lbl.pack(side="left")
        tk.Label(brand_lbl, text="DEAD", bg=_CARD, fg=_RED, font=("Segoe UI", 16, "bold")).pack(side="left")
        tk.Label(brand_lbl, text="VERINE", bg=_CARD, fg=_GOLD, font=("Segoe UI", 16, "bold")).pack(side="left")
        tk.Label(brand_lbl, text=f"  v{APP_VERSION}", bg=_CARD, fg=_MUTED, font=("Segoe UI", 9)).pack(side="left", pady=(4, 0))

        cursor_pill = tk.Label(
            brand_row,
            text="Cursor: NORMAL (Offline)",
            bg=_CARD_ALT,
            fg=_MUTED,
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
        )
        cursor_pill.pack(side="right")

        # --- Tab Bar ---
        tab_bar = tk.Frame(root, bg=_BG, padx=16, pady=10)
        tab_bar.pack(fill="x")
        tab_btns: dict[str, tk.Button] = {}
        pages: dict[str, tk.Frame] = {}

        def _switch_tab(name: str) -> None:
            self._active_tab = name
            for k, b in tab_btns.items():
                if k == name:
                    b.configure(bg=_BLUE, fg="#FFFFFF")
                else:
                    b.configure(bg=_CARD, fg=_MUTED)
            for k, p in pages.items():
                if k == name:
                    p.pack(fill="both", expand=True, padx=16, pady=(0, 10))
                else:
                    p.pack_forget()
            _refresh()

        for tab_key, tab_label in (
            ("home", "Home"),
            ("apps", "Apps Online"),
            ("wifi", "My Wi-Fi"),
            ("shield", "Shield & Settings"),
        ):
            btn = tk.Button(
                tab_bar,
                text=tab_label,
                command=lambda k=tab_key: _switch_tab(k),
                relief="flat",
                bd=0,
                padx=14,
                pady=6,
                cursor="hand2",
                font=("Segoe UI", 9, "bold"),
                activebackground=_BLUE,
                activeforeground="#FFFFFF",
            )
            btn.pack(side="left", padx=(0, 6))
            tab_btns[tab_key] = btn

        # Bottom subtle action strip
        footer = tk.Frame(root, bg=_CARD, padx=16, pady=8, highlightbackground=_BORDER, highlightthickness=1)
        footer.pack(side="bottom", fill="x")
        tk.Label(
            footer,
            text="Closing this window hides it to the taskbar tray • Cursor stays normal in offline apps like File Explorer.",
            bg=_CARD,
            fg=_MUTED,
            font=("Segoe UI", 8),
        ).pack(side="left")
        tk.Button(
            footer,
            text="Quit & Restore Cursor",
            command=lambda: (self._on_quit(), self.quit()),
            bg=_RED,
            fg="#FFFFFF",
            relief="flat",
            bd=0,
            padx=12,
            pady=4,
            cursor="hand2",
            font=("Segoe UI", 8, "bold"),
        ).pack(side="right")

        # Container for pages
        body = tk.Frame(root, bg=_BG)
        body.pack(fill="both", expand=True)

        # ================== PAGE 1: HOME ==================
        p_home = tk.Frame(body, bg=_BG)
        pages["home"] = p_home

        verdict_card = tk.Frame(p_home, bg=_CARD, padx=16, pady=14, highlightbackground=_BORDER, highlightthickness=1)
        verdict_card.pack(fill="x", pady=(0, 10))

        v_left = tk.Frame(verdict_card, bg=_CARD)
        v_left.pack(side="left", fill="both", expand=True)
        verdict_title = tk.Label(v_left, text="ALL GOOD", bg=_CARD, fg=_GREEN, font=("Segoe UI", 13, "bold"), anchor="w")
        verdict_title.pack(fill="x")
        verdict_sub = tk.Label(
            v_left,
            text="Nothing sketchy spotted. Your Wi-Fi looks totally fine.",
            bg=_CARD,
            fg=_FG,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=500,
            justify="left",
        )
        verdict_sub.pack(fill="x", pady=(3, 0))

        # Mini live cursor preview on right of verdict card
        v_right = tk.Frame(verdict_card, bg=_CARD)
        v_right.pack(side="right", padx=(12, 0))
        preview_lbl = tk.Label(v_right, bg=_CARD, bd=0)
        preview_lbl.pack()
        preview_cap = tk.Label(v_right, text="Stock Arrow", bg=_CARD, fg=_MUTED, font=("Segoe UI", 8))
        preview_cap.pack(pady=(2, 0))

        # Stats row (3 clean cards)
        stats_row = tk.Frame(p_home, bg=_BG)
        stats_row.pack(fill="x", pady=(0, 10))
        stat_vars: dict[str, tk.Label] = {}
        for i, (key, title) in enumerate((
            ("hp", "Shield Health"),
            ("speed", "Internet Speed"),
            ("wifi", "Wi-Fi & Apps"),
        )):
            sc = tk.Frame(stats_row, bg=_CARD, padx=14, pady=10, highlightbackground=_BORDER, highlightthickness=1)
            sc.pack(side="left", fill="both", expand=True, padx=(0 if i == 0 else 8, 0))
            tk.Label(sc, text=title, bg=_CARD, fg=_MUTED, font=("Segoe UI", 8)).pack(anchor="w")
            lbl = tk.Label(sc, text="--", bg=_CARD, fg=_FG, font=("Segoe UI", 12, "bold"))
            lbl.pack(anchor="w", pady=(2, 0))
            stat_vars[key] = lbl

        # cursor.me live quote / alert box
        quote_card = tk.Frame(p_home, bg=_CARD, padx=14, pady=12, highlightbackground=_GOLD, highlightthickness=1)
        quote_card.pack(fill="x", pady=(0, 10))
        quote_hdr = tk.Label(quote_card, text="cursor.me SAYS", bg=_CARD, fg=_GOLD, font=("Segoe UI", 9, "bold"), anchor="w")
        quote_hdr.pack(fill="x")
        quote_lbl = tk.Label(
            quote_card,
            text="Warming up...",
            bg=_CARD,
            fg=_FG,
            font=("Segoe UI", 9),
            anchor="w",
            wraplength=680,
            justify="left",
        )
        quote_lbl.pack(fill="x", pady=(4, 0))
        hint_lbl = tk.Label(
            quote_card,
            text="",
            bg=_CARD,
            fg=_MUTED,
            font=("Segoe UI", 8),
            anchor="w",
            wraplength=680,
            justify="left",
        )
        hint_lbl.pack(fill="x", pady=(4, 0))

        # Quick action buttons row
        btn_row = tk.Frame(p_home, bg=_BG)
        btn_row.pack(fill="x")

        def _make_btn(parent, text, cmd, bg=_CARD_ALT, fg=_FG):
            return tk.Button(
                parent,
                text=text,
                command=cmd,
                bg=bg,
                fg=fg,
                relief="flat",
                bd=0,
                padx=14,
                pady=8,
                cursor="hand2",
                font=("Segoe UI", 9, "bold"),
                activebackground=_BLUE,
                activeforeground="#FFFFFF",
            )

        _make_btn(btn_row, "Scan Wi-Fi", self._on_crawl, bg=_BLUE, fg="#FFFFFF").pack(side="left", padx=(0, 8))
        _make_btn(btn_row, "Clear Alerts", self._on_heal, bg="#1F5F34", fg="#E6FBE9").pack(side="left", padx=(0, 8))
        _make_btn(btn_row, "Approve New Device", self._on_trust).pack(side="left", padx=(0, 8))
        _make_btn(btn_row, "Tell a Joke", self._on_joke, bg=_CARD_ALT, fg=_GOLD).pack(side="left", padx=(0, 8))
        lock_btn_home = _make_btn(btn_row, "Lockdown", self._on_toggle_lockdown, bg="#5B161B", fg="#FFD5D8")
        lock_btn_home.pack(side="right")

        # ================== PAGE 2: APPS ONLINE ==================
        p_apps = tk.Frame(body, bg=_BG)
        pages["apps"] = p_apps
        apps_list = tk.Frame(p_apps, bg=_BG)
        apps_list.pack(fill="both", expand=True)

        # ================== PAGE 3: MY WI-FI ==================
        p_wifi = tk.Frame(body, bg=_BG)
        pages["wifi"] = p_wifi
        wifi_top = tk.Frame(p_wifi, bg=_BG)
        wifi_top.pack(fill="x", pady=(0, 8))
        tk.Label(wifi_top, text="Who Is On My Wi-Fi?", bg=_BG, fg=_FG, font=("Segoe UI", 11, "bold")).pack(side="left")
        _make_btn(wifi_top, "Approve New", self._on_trust).pack(side="right", padx=(6, 0))
        _make_btn(wifi_top, "Scan Wi-Fi Now", self._on_crawl, bg=_BLUE, fg="#FFFFFF").pack(side="right")
        wifi_list = tk.Frame(p_wifi, bg=_BG)
        wifi_list.pack(fill="both", expand=True)

        # ================== PAGE 4: SHIELD & SETTINGS ==================
        p_shield = tk.Frame(body, bg=_BG)
        pages["shield"] = p_shield

        setting_rows: dict[str, tuple[tk.Label, tk.Button]] = {}

        def _add_toggle_card(key: str, title: str, desc: str, cmd: Callable[[], object]) -> None:
            card = tk.Frame(p_shield, bg=_CARD, padx=14, pady=10, highlightbackground=_BORDER, highlightthickness=1)
            card.pack(fill="x", pady=(0, 8))
            left = tk.Frame(card, bg=_CARD)
            left.pack(side="left", fill="both", expand=True)
            tk.Label(left, text=title, bg=_CARD, fg=_FG, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
            tk.Label(left, text=desc, bg=_CARD, fg=_MUTED, font=("Segoe UI", 8), anchor="w", wraplength=540, justify="left").pack(fill="x", pady=(2, 0))
            btn = tk.Button(card, text="ON", command=lambda: (cmd(), _refresh()), relief="flat", bd=0, width=9, pady=6, cursor="hand2", font=("Segoe UI", 9, "bold"))
            btn.pack(side="right", padx=(12, 0))
            st_lbl = tk.Label(card, text="", bg=_CARD, fg=_MUTED, font=("Segoe UI", 8))
            st_lbl.pack(side="right")
            setting_rows[key] = (st_lbl, btn)

        _add_toggle_card(
            "cursor_glow",
            "Cursor AI Glow (Exact Windows Size)",
            "Quietly glows inside your arrow only when using browsers/network apps. Stays 100% stock Windows normal in File Explorer, Notepad, Desktop, etc.",
            self._on_toggle_cursor_glow,
        )
        _add_toggle_card(
            "overlay",
            "Thought-Bubble Whispers",
            "Shows a sleek comic whisper above the tray icon for YouTube moods, Tor blocks, and fake-site warnings.",
            self._on_toggle_overlay,
        )
        _add_toggle_card(
            "animate_tray",
            "Animated Taskbar Mask Icon",
            "Claw shimmer, eye blinks, cyan scan ring while scanning Wi-Fi, and green healing pulse.",
            self._on_toggle_animate,
        )
        _add_toggle_card(
            "mute",
            "Mute Windows Pop-ups",
            "Silences toast notifications while keeping monitoring and cursor alerts running.",
            self._on_toggle_mute,
        )
        _add_toggle_card(
            "lockdown",
            "Lockdown Mode (Block Unsolicited Ports + Tor)",
            "Requires Administrator. Blocks all unsolicited inbound ports, Tor (9001–9150), and risky backdoor ports while keeping normal browsing alive.",
            self._on_toggle_lockdown,
        )

        # --- Refresh loop ---
        def _clear_children(frame: tk.Frame) -> None:
            for w in frame.winfo_children():
                w.destroy()

        def _refresh() -> None:
            if stop_flag() or self._closed:
                root.quit()
                return
            if self._visible:
                snap = self._get_snapshot()
                prefs = self._get_prefs()

                # Top cursor status pill
                cs_key = snap.cursor_state_key or CURSOR_OFFLINE
                pill_fg = (
                    _MUTED if cs_key == CURSOR_OFFLINE
                    else _RED_BRIGHT if cs_key == CURSOR_DANGER
                    else _GOLD if cs_key == CURSOR_GOOD
                    else _BLUE if cs_key == CURSOR_SCANNING
                    else _GREEN if cs_key == CURSOR_HEALING
                    else _FG
                )
                cursor_pill.configure(text=f"● {snap.cursor_status}", fg=pill_fg)

                # Verdict
                t_col = (
                    _GREEN if snap.threat_level == ThreatLevel.CHILL
                    else _GOLD if snap.threat_level == ThreatLevel.SUS
                    else _ORANGE if snap.threat_level == ThreatLevel.SPICY
                    else _RED_BRIGHT
                )
                verdict_title.configure(
                    text=snap.threat_level.value if snap.threat_level != ThreatLevel.CHILL else "ALL GOOD",
                    fg=t_col,
                )
                verdict_sub.configure(text=friendly_verdict(snap.threat_level, snap.active_alert_count, snap.crawling))

                # Live cursor zoom preview
                preview_lbl.configure(image=self._build_cursor_preview(cs_key))
                cap_map = {
                    CURSOR_OFFLINE: "Normal Arrow",
                    CURSOR_IDLE_NET: "AI Idle Glow",
                    CURSOR_GOOD: "Good Mood",
                    CURSOR_SCANNING: "Scanning",
                    CURSOR_HEALING: "Healing",
                    CURSOR_DANGER: "Alert Pulse",
                    CURSOR_LOCKDOWN: "Lockdown",
                }
                preview_cap.configure(text=cap_map.get(cs_key, cs_key))

                # Stats
                down_txt = f"{snap.download_kbps / 1024:.1f} MB/s" if snap.download_kbps >= 1024 else f"{snap.download_kbps:.0f} KB/s"
                up_txt = f"{snap.upload_kbps / 1024:.1f} MB/s" if snap.upload_kbps >= 1024 else f"{snap.upload_kbps:.0f} KB/s"
                stat_vars["hp"].configure(text=f"{int(round(snap.healing_factor))}%", fg=_GREEN if snap.healing_factor >= 70 else _GOLD if snap.healing_factor >= 40 else _RED_BRIGHT)
                stat_vars["speed"].configure(text=f"↓ {down_txt}  ↑ {up_txt}")
                live_wifi = len([d for d in snap.lan_devices if d.alive])
                apps_cnt = len(summarize_apps(snap.connections, max_apps=50))
                stat_vars["wifi"].configure(text=f"{live_wifi} devices • {apps_cnt} apps")

                # Home quote or active alert
                active_alerts = [a for a in snap.alerts if not a.acknowledged]
                if active_alerts:
                    a = active_alerts[0]
                    quote_card.configure(highlightbackground=_RED_BRIGHT)
                    quote_hdr.configure(text=f"! ALERT: {a.title}", fg=_RED_BRIGHT)
                    quote_lbl.configure(text=f"\"{a.quip}\"")
                    hint_lbl.configure(text=f"What to do: {friendly_alert_hint(a.kind)}")
                else:
                    quote_card.configure(highlightbackground=_GOLD)
                    quote_hdr.configure(text="cursor.me SAYS", fg=_GOLD)
                    latest_msg = snap.feed[0].message if snap.feed else "Keeping an eye on your Wi-Fi quietly."
                    quote_lbl.configure(text=latest_msg)
                    hint_lbl.configure(text=f"This PC: {snap.net_context.local_ip or '...'}   •   Router: {snap.net_context.gateway_ip or '...'}")

                lock_btn_home.configure(
                    text="Lift Lockdown" if snap.lockdown_active else "Lockdown",
                    bg="#1F5F34" if snap.lockdown_active else "#5B161B",
                )

                # Tab 2: Apps Online
                if self._active_tab == "apps":
                    _clear_children(apps_list)
                    apps = summarize_apps(snap.connections, max_apps=8)
                    if not apps:
                        tk.Label(apps_list, text="No apps talking to the internet right now.", bg=_BG, fg=_MUTED, font=("Segoe UI", 10)).pack(pady=30)
                    for app in apps:
                        row = tk.Frame(apps_list, bg=_CARD, padx=14, pady=8, highlightbackground=_BORDER, highlightthickness=1)
                        row.pack(fill="x", pady=(0, 6))
                        left = tk.Frame(row, bg=_CARD)
                        left.pack(side="left", fill="x", expand=True)
                        tk.Label(left, text=app.app_name, bg=_CARD, fg=_FG, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
                        tk.Label(left, text=f"{app.targets}  •  {app.link_count} link(s)", bg=_CARD, fg=_MUTED, font=("Segoe UI", 8), anchor="w").pack(fill="x")
                        sc = _RED_BRIGHT if app.safety_key == "danger" else _GOLD if app.safety_key == "warn" else _GREEN
                        tk.Label(row, text=app.safety_label, bg=_CARD_ALT, fg=sc, padx=10, pady=3, font=("Segoe UI", 8, "bold")).pack(side="right")

                # Tab 3: My Wi-Fi
                elif self._active_tab == "wifi":
                    _clear_children(wifi_list)
                    for d in snap.lan_devices[:10]:
                        row = tk.Frame(wifi_list, bg=_CARD, padx=14, pady=8, highlightbackground=_BORDER, highlightthickness=1)
                        row.pack(fill="x", pady=(0, 6))
                        left = tk.Frame(row, bg=_CARD)
                        left.pack(side="left", fill="x", expand=True)
                        tk.Label(left, text=friendly_device_name(d), bg=_CARD, fg=_FG, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
                        tk.Label(left, text=f"{d.ip}   •   ID: {d.mac}", bg=_CARD, fg=_MUTED, font=("Segoe UI", 8), anchor="w").pack(fill="x")
                        label, sk = friendly_device_status(d)
                        sc = _RED_BRIGHT if sk == "danger" else _GOLD if sk in ("warn", "gold") else _BLUE if sk == "cyan" else _GREEN if sk == "good" else _MUTED
                        tk.Label(row, text=label, bg=_CARD_ALT, fg=sc, padx=10, pady=3, font=("Segoe UI", 8, "bold")).pack(side="right")

                # Tab 4: Settings
                elif self._active_tab == "shield":
                    toggles = {
                        "cursor_glow": prefs.get("cursor_glow", True),
                        "overlay": prefs.get("overlay", True),
                        "animate_tray": prefs.get("animate_tray", True),
                        "mute": prefs.get("mute", False),
                        "lockdown": snap.lockdown_active,
                    }
                    for k, val in toggles.items():
                        _, btn = setting_rows[k]
                        if k == "lockdown":
                            btn.configure(text="ON (Lift)" if val else "OFF (Enable)", bg=_RED if val else _CARD_ALT, fg="#FFFFFF" if val else _FG)
                        elif k == "mute":
                            btn.configure(text="MUTED" if val else "ACTIVE", bg=_ORANGE if val else "#1F5F34", fg="#111111" if val else "#FFFFFF")
                        else:
                            btn.configure(text="ON" if val else "OFF", bg="#1F5F34" if val else _CARD_ALT, fg="#E6FBE9" if val else _MUTED)

            root.after(650, _refresh)

        _switch_tab("home")
        if self._start_hidden:
            root.withdraw()
            self._visible = False
        root.after(200, _refresh)
        try:
            root.mainloop()
        finally:
            self._closed = True
