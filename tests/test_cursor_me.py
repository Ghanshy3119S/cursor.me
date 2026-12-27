"""Unit and smoke tests for cursor.me."""

from __future__ import annotations

import io
import random
import tempfile
import unittest
from pathlib import Path

from rich.console import Console

from cursor_me.cursor_skin import (
    CURSOR_DANGER,
    CURSOR_IDLE_NET,
    CURSOR_OFFLINE,
    CURSOR_SCANNING,
    VALID_CURSOR_STYLES,
    encode_cur_bytes,
    get_user_cursor_size,
    is_network_foreground_app,
    render_cursor_frame,
    render_morph_sequence,
)
from cursor_me.cursor_whisper import (
    GLYPH_TOR,
    GLYPH_WARN,
    _compute_cursor_anchor_from_bounds,
    _measure_hcursor_anchor,
    render_thinking_dots,
    render_whisper_pill,
)
from cursor_me.powers import (
    AD_BLOCK_DOMAINS,
    get_active_interface_name,
    get_current_dns_preset,
    has_hosts_block,
    inspect_file_summary,
    scan_text_safety,
    toggle_hosts_block,
)
from cursor_me.selection_watch import classify_selection_text
from cursor_me.studio_server import StudioServer, _safe_terminate_pid
from cursor_me.friendly import (
    friendly_app_name,
    friendly_destination,
    summarize_apps,
)
from cursor_me.icon import (
    STATE_CRAWLING,
    STATE_HEALING,
    render_animation_frames,
    render_cursor_me_icon,
)
from cursor_me.lockdown import enable_lockdown, get_lockdown_status
from cursor_me.models import ThreatLevel
from cursor_me.overlay import (
    _pil_to_premultiplied_bgra,
    compute_bubble_geometry,
    render_overlay_preview,
)
from cursor_me.window_watch import classify_window_title
from cursor_me.monitor import (
    BandwidthTracker,
    BeaconTracker,
    CursorMeMonitor,
    ScanBurstTracker,
    detect_arp_anomalies,
    detect_dns_change,
    is_risky_executable_path,
)
from cursor_me.netinfo import classify_ip, parse_arp_table, parse_ipconfig
from cursor_me.messages import StatusMessages
from cursor_me.state import EventLogger, StateStore
from cursor_me.tui import CursorMeTUI
from cursor_me.vendors import is_broadcast_or_multicast_mac, is_randomized_mac, lookup_vendor, normalize_mac


SAMPLE_IPCONFIG = """
Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . :
   Physical Address. . . . . . . . . : 30-C5-99-EB-37-DA
   Media State . . . . . . . . . . . : Media disconnected

Wireless LAN adapter WiFi:

   Connection-specific DNS Suffix  . : home.local
   Physical Address. . . . . . . . . : E0-E2-58-A5-2A-30
   IPv4 Address. . . . . . . . . . . : 192.168.1.42(Preferred)
   Default Gateway . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 1.1.1.1
                                       8.8.8.8
                                       0.0.0.0
"""

SAMPLE_ARP = """
Interface: 192.168.1.42 --- 0x10
  Internet Address      Physical Address      Type
  192.168.1.1           14-cc-20-aa-bb-cc     dynamic
  192.168.1.25          a2-4f-11-22-33-44     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static

Interface: 172.16.0.5 --- 0x12
  Internet Address      Physical Address      Type
  172.16.0.1            00-15-5d-01-02-03     dynamic
"""


class VendorAndParsingTests(unittest.TestCase):
    def test_mac_normalization_and_classification(self) -> None:
        self.assertEqual(normalize_mac("14-cc-20-aa-bb-cc"), "14:CC:20:AA:BB:CC")
        self.assertEqual(lookup_vendor("14-cc-20-aa-bb-cc"), "TP-Link")
        self.assertTrue(is_randomized_mac("A2:4F:11:22:33:44"))
        self.assertEqual(lookup_vendor("A2:4F:11:22:33:44"), "Private/Randomized MAC")
        self.assertFalse(is_randomized_mac("14:CC:20:AA:BB:CC"))
        self.assertTrue(is_broadcast_or_multicast_mac("FF:FF:FF:FF:FF:FF"))
        self.assertTrue(is_broadcast_or_multicast_mac("01:00:5E:00:00:16"))
        self.assertFalse(is_broadcast_or_multicast_mac("14:CC:20:AA:BB:CC"))

    def test_parse_ipconfig(self) -> None:
        ctx = parse_ipconfig(SAMPLE_IPCONFIG)
        self.assertEqual(ctx.local_ip, "192.168.1.42")
        self.assertEqual(ctx.subnet_prefix, "192.168.1")
        self.assertEqual(ctx.gateway_ip, "192.168.1.1")
        self.assertEqual(ctx.local_mac, "E0:E2:58:A5:2A:30")
        self.assertEqual(ctx.dns_servers, ["1.1.1.1", "8.8.8.8"])

    def test_parse_arp_table_filters_interface_and_broadcast(self) -> None:
        pairs = parse_arp_table(SAMPLE_ARP, interface_ip="192.168.1.42")
        self.assertEqual(
            pairs,
            [
                ("192.168.1.1", "14:CC:20:AA:BB:CC"),
                ("192.168.1.25", "A2:4F:11:22:33:44"),
            ],
        )

    def test_classify_ip(self) -> None:
        self.assertEqual(classify_ip("127.0.0.1"), (False, "loopback"))
        self.assertEqual(classify_ip("192.168.1.5"), (False, "lan"))
        self.assertEqual(classify_ip("1.1.1.1"), (True, "external"))
        self.assertEqual(classify_ip("0.0.0.0"), (False, "any"))


class DetectionHeuristicTests(unittest.TestCase):
    def test_arp_spoof_and_duplicate_mac(self) -> None:
        findings = detect_arp_anomalies(
            [
                ("192.168.1.1", "DE:AD:BE:EF:CA:FE"),
                ("192.168.1.15", "DE:AD:BE:EF:CA:FE"),
            ],
            gateway_ip="192.168.1.1",
            baseline_gateway_mac="14:CC:20:AA:BB:CC",
        )
        kinds = {f["kind"] for f in findings}
        self.assertIn("arp_spoof", kinds)
        self.assertIn("duplicate_mac", kinds)

    def test_dns_change(self) -> None:
        self.assertFalse(detect_dns_change(["1.1.1.1", "8.8.8.8"], ["8.8.8.8", "1.1.1.1"]))
        self.assertTrue(detect_dns_change(["9.9.9.9"], ["1.1.1.1"]))
        self.assertFalse(detect_dns_change(["1.1.1.1"], []))

    def test_risky_path(self) -> None:
        self.assertTrue(is_risky_executable_path(r"C:\Users\Test\Downloads\sketchy.exe"))
        self.assertTrue(is_risky_executable_path(r"C:\Users\Test\AppData\Local\Temp\drop.exe"))
        self.assertFalse(is_risky_executable_path(r"C:\Program Files\Google\Chrome\chrome.exe"))

    def test_scan_burst_tracker(self) -> None:
        tracker = ScanBurstTracker(window_s=10.0, outbound_threshold=5, inbound_threshold=4)
        hit = None
        for idx, port in enumerate([22, 80, 443, 8080]):
            hit = tracker.record("in:1.2.3.4", port, now=100.0 + idx, inbound=True)
        self.assertEqual(hit, 4)

    def test_beacon_tracker(self) -> None:
        tracker = BeaconTracker(min_samples=6, min_gap_s=4.0, max_gap_s=60.0, max_cv=0.16)
        mean_gap = None
        for i in range(6):
            mean_gap = tracker.record_connection("evil.exe:1.2.3.4:443", now=100.0 + i * 10.0)
        self.assertIsNotNone(mean_gap)
        self.assertAlmostEqual(mean_gap or 0.0, 10.0, places=1)

    def test_bandwidth_spike_tracker(self) -> None:
        bt = BandwidthTracker(history_len=10)
        sent, recv = 0, 0
        now = 10.0
        bt.update(sent, recv, now)
        for _ in range(15):
            now += 1.0
            recv += 100 * 1024  # steady 100 KB/s
            _, _, spiked = bt.update(sent, recv, now)
            self.assertFalse(spiked)
        now += 1.0
        recv += 10 * 1024 * 1024  # sudden 10 MB/s spike
        _, down_kbps, spiked = bt.update(sent, recv, now)
        self.assertTrue(spiked)
        self.assertGreater(down_kbps, 9000.0)


class QuipStateIconAndTuiTests(unittest.TestCase):
    def test_status_messages_clean_and_formatted(self) -> None:
        sm = StatusMessages()
        self.assertIn("monitoring", sm.get("startup").lower())
        self.assertIn("1.2.3.4", sm.get("arp_spoof", ip="1.2.3.4", mac="AA:BB:CC:DD:EE:FF"))

    def test_state_persistence_and_logging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            log_path = Path(td) / "events.jsonl"
            s = StateStore(path=state_path)
            s.trust_device("aa-bb-cc-dd-ee-ff", "Phone")
            s.trust_port(5173)
            s.set_gateway_mac("192.168.1.1", "11:22:33:44:55:66")
            s.set_baseline_dns(["1.1.1.1"])
            s.set_muted(True)

            s2 = StateStore(path=state_path)
            self.assertTrue(s2.is_device_trusted("AA:BB:CC:DD:EE:FF"))
            self.assertEqual(s2.get_device_label("aa:bb:cc:dd:ee:ff"), "Phone")
            self.assertTrue(s2.is_port_trusted(5173))
            self.assertEqual(s2.get_gateway_mac("192.168.1.1"), "11:22:33:44:55:66")
            self.assertTrue(s2.muted)
            self.assertTrue(s2.animate_tray)
            s2.set_animate_tray(False)
            self.assertFalse(StateStore(path=state_path).animate_tray)
            self.assertTrue(s2.cursor_glow_enabled)
            s2.set_cursor_glow_enabled(False)
            self.assertFalse(StateStore(path=state_path).cursor_glow_enabled)
            self.assertEqual(s2.cursor_mode, "events")
            s2.set_cursor_mode("browsers")
            self.assertEqual(StateStore(path=state_path).cursor_mode, "browsers")
            s2.set_cursor_mode("nonsense")  # invalid value falls back cleanly to events
            self.assertEqual(StateStore(path=state_path).cursor_mode, "events")
            self.assertTrue(s2.cursor_all_types)
            s2.set_cursor_all_types(False)
            self.assertFalse(StateStore(path=state_path).cursor_all_types)
            self.assertEqual(s2.cursor_fps, 30)
            self.assertTrue(s2.paste_intent_enabled)
            s2.set_paste_intent_enabled(False)
            self.assertFalse(StateStore(path=state_path).paste_intent_enabled)
            self.assertTrue(s2.wheel_clip_enabled)
            s2.set_wheel_clip_enabled(False)
            self.assertFalse(StateStore(path=state_path).wheel_clip_enabled)
            self.assertEqual(s2.wheel_clip_trigger, "alt")
            s2.set_wheel_clip_trigger("rmb")
            self.assertEqual(StateStore(path=state_path).wheel_clip_trigger, "rmb")
            s2.set_wheel_clip_trigger("ctrl")  # invalid falls back safely to alt (zoom untouched!)
            self.assertEqual(StateStore(path=state_path).wheel_clip_trigger, "alt")
            self.assertTrue(s2.wheel_clip_autopaste)
            s2.set_wheel_clip_autopaste(False)
            self.assertFalse(StateStore(path=state_path).wheel_clip_autopaste)
            s2.set_cursor_fps(60)
            self.assertEqual(StateStore(path=state_path).cursor_fps, 60)
            s2.set_cursor_fps(999)  # invalid value falls back cleanly to 30
            self.assertEqual(StateStore(path=state_path).cursor_fps, 30)

            logger = EventLogger(path=log_path)
            logger.log_event("test", {"ok": True})
            self.assertTrue(log_path.exists())
            self.assertIn('"ok": true', log_path.read_text(encoding="utf-8"))

    def test_icon_rendering_all_levels(self) -> None:
        for level in ThreatLevel:
            img = render_cursor_me_icon(level, size=64)
            self.assertEqual(img.size, (64, 64))
            self.assertEqual(img.mode, "RGBA")

    def test_animated_icon_frames_differ_across_all_states(self) -> None:
        for state in [*(lvl.value for lvl in ThreatLevel), STATE_CRAWLING, STATE_HEALING]:
            frames = render_animation_frames(state, size=64)
            self.assertGreaterEqual(len(frames), 6)
            unique_bytes = {f.tobytes() for f in frames}
            self.assertGreater(len(unique_bytes), 2, f"State {state} should animate with distinct frames")

    def test_demo_alerts_heal_and_all_tui_views(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = StateStore(path=Path(td) / "state.json")
            logger = EventLogger(path=Path(td) / "log.jsonl")
            mon = CursorMeMonitor(state=state, logger=logger, enable_dns=False)
            try:
                mon.inject_demo_event(0)
                mon.inject_demo_event(3)  # CRITICAL ARP spoof
                snap = mon.get_snapshot()
                self.assertEqual(snap.threat_level, ThreatLevel.MAXIMUM_EFFORT)
                self.assertLess(snap.healing_factor, 100.0)
                self.assertEqual(snap.active_alert_count, 2)

                tui = CursorMeTUI(
                    get_snapshot=mon.get_snapshot,
                    on_crawl=lambda: None,
                    on_heal=mon.heal_all_alerts,
                    on_trust=mon.trust_latest_new_device,
                    on_joke=mon.drop_joke,
                    on_toggle_mute=mon.toggle_mute,
                    on_hide_to_tray=lambda: None,
                    on_quit=lambda: None,
                )
                buf = io.StringIO()
                con = Console(file=buf, width=120, height=34, force_terminal=False)
                for idx in range(4):
                    tui._view_idx = idx
                    con.print(tui.render(snap))
                rendered = buf.getvalue()
                self.assertIn("cursor.me", rendered)
                self.assertIn("DANGER! POSSIBLE ATTACK", rendered)

                cleared = mon.heal_all_alerts()
                self.assertEqual(cleared, 2)
                after = mon.get_snapshot()
                self.assertEqual(after.threat_level, ThreatLevel.CHILL)
                self.assertEqual(after.healing_factor, 100.0)
            finally:
                mon.close()

    def test_friendly_translators_and_grouping(self) -> None:
        self.assertEqual(friendly_app_name("chrome.exe"), "Google Chrome")
        self.assertEqual(friendly_app_name("svchost.exe"), "Windows Services")
        self.assertEqual(friendly_destination("ec2-34-12-11-1.compute-1.amazonaws.com", "34.12.11.1"), "Amazon Cloud")
        self.assertEqual(friendly_destination("", "1.1.1.1"), "Cloudflare DNS")
        mon = CursorMeMonitor(enable_dns=False, enable_window_watch=False)
        try:
            snap = mon.poll_once()
            apps = summarize_apps(snap.connections, max_apps=5)
            self.assertIsInstance(apps, list)
        finally:
            mon.close()

    def test_window_title_classifier_mood_bad_site_and_tor(self) -> None:
        yt = classify_window_title("Funny Cats - YouTube - Brave", "brave.exe")
        self.assertIsNotNone(yt)
        self.assertEqual(yt.kind, "mood")
        self.assertEqual(yt.category, "mood_youtube")

        tor = classify_window_title("privacy.onion - Tor Browser", "firefox.exe")
        self.assertIsNotNone(tor)
        self.assertEqual(tor.kind, "tor")

        scam = classify_window_title("Login - paypa1.com - Chrome", "chrome.exe")
        self.assertIsNotNone(scam)
        self.assertEqual(scam.kind, "bad_site")

        lure = classify_window_title("Claim Free Nitro Now!", "brave.exe")
        self.assertIsNotNone(lure)
        self.assertEqual(lure.kind, "bad_site")

        self.assertIsNone(classify_window_title("cursor.me - Network Guardian", "cmd.exe"))

    def test_lockdown_status_and_non_admin_guard(self) -> None:
        # Read-only status query should never crash
        self.assertIsInstance(get_lockdown_status(), bool)
        res = enable_lockdown()
        if res.needs_admin:
            self.assertFalse(res.ok)
            self.assertIn("Administrator", res.message)

    def test_overlay_preview_render(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bubble.png"
            render_overlay_preview(str(out), "cursor.me", "YouTube time!", mood="good")
            self.assertTrue(out.exists())
            self.assertGreater(out.stat().st_size, 1000)

    def test_bubble_geometry_targets_tray_icon_and_bgra_premul(self) -> None:
        # Simulate cursor.me tray icon sitting left of the clock (x=1360..1392 on a 2048px wide screen)
        x, y, tail_x = compute_bubble_geometry((0, 0, 2048, 1104), (1360, 1104, 1392, 1152))
        self.assertEqual(x + tail_x, 1376)  # thought dots align dead-center over the icon!
        self.assertLessEqual(y + 148, 1104)

        from PIL import Image
        px = Image.new("RGBA", (1, 1), (200, 100, 50, 128))
        bgra = _pil_to_premultiplied_bgra(px)
        self.assertEqual(len(bgra), 4)
        self.assertEqual(bgra[3], 128)
        self.assertEqual(bgra[2], 100)  # red premultiplied by ~0.5

    def test_cursor_offline_vs_network_and_cur_encoding(self) -> None:
        # Offline Windows apps MUST stay stock normal even if they ever had a PID listed
        self.assertFalse(is_network_foreground_app("explorer.exe", pid=100, external_pids={100}))
        self.assertFalse(is_network_foreground_app("notepad.exe", pid=101, external_pids=()))
        self.assertFalse(is_network_foreground_app("calc.exe", pid=102, external_pids=()))
        self.assertFalse(is_network_foreground_app("Taskmgr.exe", pid=103, external_pids=()))

        # Browsers & network apps wake up the subtle glow-scan cursor
        self.assertTrue(is_network_foreground_app("brave.exe", pid=200, external_pids=()))
        self.assertTrue(is_network_foreground_app("chrome.exe", pid=201, external_pids=()))
        self.assertTrue(is_network_foreground_app("spotify.exe", pid=202, external_pids=()))
        self.assertTrue(is_network_foreground_app("custom_updater.exe", pid=999, external_pids={999}))

        sz = get_user_cursor_size()
        self.assertGreaterEqual(sz, 16)
        self.assertLessEqual(sz, 128)

        frame = render_cursor_frame(CURSOR_IDLE_NET, 0, size=32)
        self.assertEqual(frame.size, (32, 32))
        cur_bytes = encode_cur_bytes([frame], hotspot_x=0, hotspot_y=0)
        # Valid ICONDIR header: reserved=0, type=2 (CUR), count=1
        self.assertEqual(cur_bytes[:6], b"\x00\x00\x02\x00\x01\x00")
        self.assertGreater(len(cur_bytes), 4000)

    def test_gui_app_imports_cleanly(self) -> None:
        from cursor_me.gui_app import CursorMeDesktopApp
        self.assertTrue(callable(CursorMeDesktopApp))

    def test_all_studio_cursor_styles_and_whisper_pills(self) -> None:
        for st in VALID_CURSOR_STYLES:
            for mood in (CURSOR_IDLE_NET, CURSOR_SCANNING, CURSOR_DANGER):
                img = render_cursor_frame(mood, 3, size=32, style=st)
                self.assertEqual(img.size, (32, 32))
                cur = encode_cur_bytes([img])
                self.assertEqual(cur[:6], b"\x00\x00\x02\x00\x01\x00")
        p1 = render_whisper_pill("fake link · close tab", GLYPH_WARN)
        p2 = render_whisper_pill("tor blocked · 9050", GLYPH_TOR)
        p2_flip = render_whisper_pill("tor blocked · 9050", GLYPH_TOR, flipped_left=True)
        self.assertGreater(p1.width, 80)
        self.assertGreaterEqual(p2.height, 18)
        self.assertEqual(p2.size, p2_flip.size)
        self.assertNotEqual(p2.tobytes(), p2_flip.tobytes())

        from cursor_me.cursor_whisper import VALID_WHISPER_STYLES
        for ws in VALID_WHISPER_STYLES:
            r_im = render_whisper_pill("fake link · close tab", GLYPH_WARN, style=ws)
            l_im = render_whisper_pill("fake link · close tab", GLYPH_WARN, style=ws, flipped_left=True)
            self.assertGreater(r_im.width, 80, ws)
            self.assertEqual(r_im.size, l_im.size, ws)
            self.assertNotEqual(r_im.tobytes(), l_im.tobytes(), ws)

        t1 = render_thinking_dots(1, GLYPH_WARN)
        t3 = render_thinking_dots(3, GLYPH_WARN)
        self.assertEqual(t1.size, t3.size)
        self.assertNotEqual(t1.tobytes(), t3.tobytes())

        # Verify dynamic cursor-shape anchoring across arrow, center-anchored, and left-handed cursors
        anc_arrow = _compute_cursor_anchor_from_bounds(2, 1, 17, 22, 2, 1, upper_max_x=10)
        anc_ibeam = _compute_cursor_anchor_from_bounds(7, 2, 13, 17, 8, 9)
        anc_wait = _compute_cursor_anchor_from_bounds(6, 6, 25, 25, 16, 16)
        anc_lefty = _compute_cursor_anchor_from_bounds(4, 1, 20, 22, 20, 1)
        self.assertEqual(anc_ibeam, (5, 1, 0))
        self.assertEqual(anc_wait, (9, 10, 0))
        self.assertGreater(anc_lefty[1], 12)
        self.assertLess(anc_arrow[0], 15)

        import os
        if os.name == "nt":
            import ctypes
            u = ctypes.windll.user32
            u.LoadCursorW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            u.LoadCursorW.restype = ctypes.c_void_p
            for idc in (32512, 32513, 32514, 32644, 32649):
                hc = u.LoadCursorW(None, ctypes.c_void_p(idc))
                anc = _measure_hcursor_anchor(int(hc or 0))
                self.assertIsNotNone(anc)
                self.assertGreaterEqual(anc[0], 2)

        # Verify smooth morph sequence & kinetic activation morphs
        from cursor_me.cursor_skin import CURSOR_GOOD, render_activation_morph, is_browser_foreground_app
        from cursor_me.app import _compute_cursor_state
        f_off = render_cursor_frame(CURSOR_OFFLINE, 0, size=32)
        f_on = render_cursor_frame(CURSOR_IDLE_NET, 0, size=32)
        morph = render_morph_sequence(f_off, f_on, steps=5)
        self.assertEqual(len(morph), 5)
        self.assertNotEqual(morph[0].tobytes(), morph[-1].tobytes())
        enter = render_activation_morph(f_off, f_on, steps=8, reverse=False)
        exit_ = render_activation_morph(f_off, f_on, steps=6, reverse=True)
        self.assertEqual(len(enter), 8)
        self.assertEqual(len(exit_), 6)
        self.assertNotEqual(enter[0].tobytes(), enter[-1].tobytes())
        self.assertNotEqual(exit_[0].tobytes(), exit_[-1].tobytes())

        # Verify universal all-cursor-type styling (IBeam vertical + Hand radial)
        from cursor_me.cursor_skin import render_styled_cursor_frames
        from PIL import Image, ImageDraw
        fake_ibeam = Image.new("RGBA", (96, 96), (0, 0, 0, 0))
        fid = ImageDraw.Draw(fake_ibeam)
        fid.rectangle((42, 16, 54, 80), fill=(255, 255, 255, 255))
        fid.rectangle((30, 16, 66, 24), fill=(255, 255, 255, 255))
        fid.rectangle((30, 72, 66, 80), fill=(255, 255, 255, 255))
        ib_frames = render_styled_cursor_frames(fake_ibeam, 32, CURSOR_SCANNING, total_frames=6, motion="vertical")
        self.assertEqual(len(ib_frames), 6)
        self.assertEqual(ib_frames[0].size, (32, 32))
        self.assertNotEqual(ib_frames[0].tobytes(), ib_frames[1].tobytes())
        rd_frames = render_styled_cursor_frames(fake_ibeam, 32, CURSOR_DANGER, total_frames=6, motion="radial")
        self.assertEqual(len(rd_frames), 6)
        self.assertNotEqual(rd_frames[0].tobytes(), rd_frames[1].tobytes())

        # Verify hotspot-pinned alignment for smaller macOS-like cursor (1, 1) -> (2, 1)
        enter_mac = render_activation_morph(f_off, f_on, steps=5, reverse=False, src_hot=(1, 1), dst_hot=(2, 1))
        self.assertEqual(len(enter_mac), 5)
        for im in enter_mac:
            self.assertEqual(im.size, (32, 32))
            self.assertIsNotNone(im.getbbox())

        # Verify cursor_mode="events" keeps cursor default normal on IDEs/browsers/dashboard
        # and only activates on real events (scan/danger/heal/whisper/lockdown)
        self.assertTrue(is_browser_foreground_app("brave.exe", "YouTube - Brave"))
        self.assertFalse(is_browser_foreground_app("brave.exe", "cursor.me"))
        self.assertFalse(is_browser_foreground_app("antigravity.exe", "control.me"))
        self.assertFalse(is_browser_foreground_app("code.exe", "app.py"))

        mon_ev = CursorMeMonitor(enable_dns=False, enable_window_watch=False)
        try:
            k_ev_brave, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="events",
                fg_info=(123, "brave.exe", "YouTube - Brave"),
            )
            k_ev_ide, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="events",
                fg_info=(124, "antigravity.exe", "control.me"),
            )
            self.assertEqual(k_ev_brave, CURSOR_OFFLINE)
            self.assertEqual(k_ev_ide, CURSOR_OFFLINE)
            import time as _t
            k_scan, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, scan_flash_until=_t.time() + 2.0,
                cursor_mode="events", fg_info=(124, "antigravity.exe", "control.me"),
            )
            self.assertEqual(k_scan, CURSOR_SCANNING)
            k_whisper, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="events",
                whisper_flash_until=_t.time() + 2.0, whisper_flash_state=CURSOR_IDLE_NET,
                fg_info=(124, "antigravity.exe", "control.me"),
            )
            self.assertEqual(k_whisper, CURSOR_IDLE_NET)
            k_br_on, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="browsers",
                fg_info=(123, "brave.exe", "Example Page - Brave"),
            )
            k_br_good, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="browsers",
                fg_info=(123, "brave.exe", "GitHub - Brave"),
            )
            k_br_ui, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="browsers",
                fg_info=(123, "brave.exe", "cursor.me"),
            )
            k_br_ide, _ = _compute_cursor_state(
                mon_ev, True, 0.0, 0.0, cursor_mode="browsers",
                fg_info=(124, "antigravity.exe", "control.me"),
            )
            self.assertEqual(k_br_on, CURSOR_IDLE_NET)
            self.assertEqual(k_br_good, CURSOR_GOOD)
            self.assertEqual(k_br_ui, CURSOR_OFFLINE)
            self.assertEqual(k_br_ide, CURSOR_OFFLINE)
        finally:
            mon_ev.close()

    def test_studio_server_auth_and_protected_pid_guard(self) -> None:
        import urllib.error
        import urllib.request

        mon = CursorMeMonitor(enable_dns=False, enable_window_watch=False)
        srv = StudioServer(
            get_snapshot=mon.get_snapshot,
            get_prefs=lambda: {"cursor_style": "satin"},
            dispatch_action=lambda a, b: {"ok": True, "action": a},
        )
        port = srv.start()
        try:
            # Without token -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=3)
            self.assertEqual(ctx.exception.code, 403)

            # With token -> 200 JSON
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/state",
                headers={"X-CM-Token": srv._token},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("threat_level", body)

            # HTML index serves cleanly
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("cursor.me", resp.read().decode("utf-8").lower())

            # Protected PID guard refuses System / self
            ok_sys, _, _ = _safe_terminate_pid(4)
            self.assertFalse(ok_sys)

            # Verify explicit MIME types for JS/CSS so Windows registry quirks never break UI
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/app.js", timeout=3) as resp:
                self.assertIn("javascript", resp.headers.get("Content-Type", ""))
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/style.css", timeout=3) as resp:
                self.assertIn("text/css", resp.headers.get("Content-Type", ""))
        finally:
            srv.stop()
            mon.close()

    def test_powers_hosts_dns_clipboard_and_file_inspect(self) -> None:
        base_hosts = "# existing comment\n127.0.0.1 mylocal.dev\n"
        added = toggle_hosts_block(base_hosts, "ADS", ("doubleclick.net", "ads.example.com"), enable=True)
        self.assertTrue(has_hosts_block(added, "ADS"))
        self.assertIn("127.0.0.1 mylocal.dev", added)
        self.assertIn("0.0.0.0 doubleclick.net", added)
        self.assertIn("0.0.0.0 www.doubleclick.net", added)

        removed = toggle_hosts_block(added, "ADS", AD_BLOCK_DOMAINS, enable=False)
        self.assertFalse(has_hosts_block(removed, "ADS"))
        self.assertIn("127.0.0.1 mylocal.dev", removed)

        self.assertEqual(get_current_dns_preset(["94.140.14.14", "94.140.15.15"]), "adguard_ads")
        self.assertEqual(get_current_dns_preset(["94.140.14.15", "94.140.15.16"]), "adguard_family")
        self.assertEqual(get_current_dns_preset(["1.1.1.3"]), "cloudflare_family")
        self.assertEqual(get_current_dns_preset([]), "dhcp")

        self.assertEqual(scan_text_safety("http://198.51.100.7/login")[0], "warn")
        self.assertEqual(scan_text_safety("https://dark.onion/")[0], "warn")
        self.assertEqual(scan_text_safety("https://paypa1.com/verify")[0], "warn")
        self.assertEqual(scan_text_safety("https://github.com/")[0], "ok")

        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "invoice.pdf.exe"
            fake.write_bytes(b"MZ" + b"\x00" * 64)
            info = inspect_file_summary(fake)
            self.assertTrue(info["is_pe"])
            self.assertTrue(any("double extension" in r for r in info["risks"]))

            hidden_pe = Path(td) / "notes.txt"
            hidden_pe.write_bytes(b"MZ" + b"\x00" * 32)
            info2 = inspect_file_summary(hidden_pe)
            self.assertTrue(any("MZ" in r for r in info2["risks"]))

        self.assertIsInstance(get_active_interface_name(), str)

    def test_sync_dns_baseline_clears_stale_dns_alert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = StateStore(path=Path(td) / "s.json")
            st.set_baseline_dns(["1.1.1.1", "1.0.0.1"])
            mon = CursorMeMonitor(state=st, enable_dns=False, enable_window_watch=False)
            try:
                from cursor_me.models import Severity
                mon._emit_alert(
                    kind="dns_change",
                    severity=Severity.HIGH,
                    title="DNS changed to 94.140.14.15, 94.140.15.16",
                    details="test",
                    quip="test",
                    entity_key="dns:test",
                )
                self.assertEqual(mon.get_snapshot().active_alert_count, 1)
                mon.sync_dns_baseline(["94.140.14.15", "94.140.15.16"])
                after = mon.get_snapshot()
                self.assertEqual(after.active_alert_count, 0)
                self.assertEqual(after.healing_factor, 100.0)
                self.assertEqual(st.get_baseline_dns(), ["94.140.14.15", "94.140.15.16"])
            finally:
                mon.close()

    def test_selection_whisper_classifier_and_secret_guard(self) -> None:
        # Privacy guard: never echo API keys or passwords
        res_secret = classify_selection_text("sk-1234567890abcdefghijklmnop")
        self.assertIsNotNone(res_secret)
        self.assertIn("secret", res_secret[0])
        self.assertNotIn("sk-1234", res_secret[0])

        self.assertIn("tor", classify_selection_text("https://hidden.onion/")[0])
        self.assertIn("fake", classify_selection_text("https://paypa1.com/login")[0])
        self.assertIn("raw ip", classify_selection_text("http://93.184.216.34/x")[0])
        self.assertIn("local ip", classify_selection_text("http://192.168.1.50/admin")[0])
        self.assertIn("github.com", classify_selection_text("https://github.com/openai")[0])
        self.assertIn("lan ip", classify_selection_text("192.168.1.42")[0])
        self.assertIn("public ip", classify_selection_text("1.1.1.1")[0])
        self.assertIn("sha256", classify_selection_text("a" * 64)[0])
        self.assertIn("md5", classify_selection_text("b" * 32)[0])
        self.assertIn("email", classify_selection_text("hello@example.com")[0])
        self.assertIn("error", classify_selection_text("Traceback (most recent call last):")[0])
        self.assertIn("json", classify_selection_text('{"ok": true}')[0])
        self.assertIn("code", classify_selection_text("def hello(): return 1")[0])
        self.assertIn("fake", classify_selection_text("visit https://paypa1.com/login right now")[0])
        self.assertIn("github.com", classify_selection_text("check github.com please")[0])
        self.assertIsNone(classify_selection_text("hi"))

        # Calm link vs text differentiation (anti-annoyance & zero false-positive links!)
        from cursor_me.selection_watch import classify_auto_selection
        # Drag-select MUST stay 100% silent on normal text, filenames, paths, and code
        for noisy in (
            "hello world meeting at five",
            "app.py",
            "style.css",
            r"e:\Ghanshyam N\control.me\app.py",
            "self.app",
            "os.path.join",
            "def hello(): return 1",
            '{"ok": true}',
            "control.me",
            "hello@example.com",
        ):
            self.assertIsNone(classify_auto_selection(noisy, source="drag"), f"drag should be silent for {noisy!r}")
        # Drag-select MUST catch real links, threats, secrets, and IPs cleanly
        lnk = classify_auto_selection("https://github.com/openai", source="drag")
        self.assertIsNotNone(lnk)
        self.assertTrue(lnk.is_link)
        self.assertIn("link ·", lnk.message)
        self.assertFalse(lnk.urgent)
        bad = classify_auto_selection("https://paypa1.com/login", source="drag")
        self.assertIsNotNone(bad)
        self.assertTrue(bad.is_link and bad.urgent)
        sec = classify_auto_selection("sk-1234567890abcdefghijklmnop", source="drag")
        self.assertIsNotNone(sec)
        self.assertTrue(sec.urgent and not sec.is_link)
        # Manual Ctrl+Alt+D MUST clearly differentiate text / file / code as "not a link"
        self.assertEqual(classify_auto_selection("hello world meeting", source="manual").kind, "text")
        self.assertIn("not a link", classify_auto_selection("hello world meeting", source="manual").message)
        self.assertEqual(classify_auto_selection("app.py", source="manual").kind, "file")
        self.assertIn("not a link", classify_auto_selection("app.py", source="manual").message)
        self.assertFalse(classify_auto_selection("self.app", source="manual").is_link)
        # Copy (Ctrl+C) catches emails & errors but stays silent on normal sentences/files
        self.assertEqual(classify_auto_selection("hello@example.com", source="copy").kind, "email")
        self.assertIsNone(classify_auto_selection("just copying a normal sentence", source="copy"))

    def test_clipboard_vault_secret_refusal_pin_filter_and_dedup(self) -> None:
        from cursor_me.clipboard_vault import ClipboardVault

        v = ClipboardVault(max_items=6)
        # MUST refuse secrets & blank text
        self.assertIsNone(v.record("   "))
        self.assertIsNone(v.record("sk-1234567890abcdefghijklmnop"))
        self.assertIsNone(v.record("password=supersecret"))
        self.assertEqual(v.count, 0)

        e1 = v.record("https://github.com/openai", cleaned_count=2)
        e2 = v.record("hello world note")
        e3 = v.record("def foo(): return 1")
        e4 = v.record("https://paypa1.com/login")
        self.assertIsNotNone(e1)
        self.assertEqual(e1.kind, "link")
        self.assertEqual(e1.cleaned_count, 2)
        self.assertEqual(e2.kind, "text")
        self.assertEqual(e3.kind, "code")
        self.assertEqual(e4.kind, "threat")

        # Dedup moves existing item to top & preserves pin
        self.assertTrue(v.toggle_pin(e2.id))
        v.record("hello world note")
        all_items = v.list_items()
        self.assertEqual(len(all_items), 4)
        self.assertEqual(all_items[0].id, e2.id)  # pinned stays on top

        # Category filtering & search
        self.assertEqual(len(v.list_items(category="links")), 2)
        self.assertEqual(len(v.list_items(category="code")), 1)
        self.assertEqual(len(v.list_items(category="pinned")), 1)
        self.assertEqual(len(v.list_items(query="github")), 1)

        # Eviction preserves pinned items when exceeding max_items
        for i in range(5):
            v.record(f"extra clip item number {i}")
        self.assertEqual(v.count, 6)
        self.assertTrue(any(it.id == e2.id for it in v.list_items(category="pinned")))

        # Clear keeps pinned items
        removed = v.clear(keep_pinned=True)
        self.assertEqual(removed, 5)
        self.assertEqual(v.count, 1)

    def test_wheel_clip_session_wrap_commit_and_cancel(self) -> None:
        from cursor_me.clipboard_vault import ClipboardVault
        from cursor_me.wheel_clip import WheelClipSession

        v = ClipboardVault()
        v.record("https://github.com/openai")
        v.record("hello note one")
        v.record("https://paypa1.com/login")
        items = v.list_items()
        s = WheelClipSession()
        self.assertIsNone(s.step(1, []))

        r0 = s.step(1, items)
        self.assertTrue(r0[0].startswith("1/3 · "))
        r1 = s.step(1, items)
        self.assertTrue(r1[0].startswith("2/3 · "))
        r2 = s.step(1, items)
        self.assertTrue(r2[0].startswith("3/3 · "))
        r_wrap = s.step(1, items)
        self.assertTrue(r_wrap[0].startswith("1/3 · "))
        r_back = s.step(-1, items)
        self.assertTrue(r_back[0].startswith("3/3 · "))

        chosen = s.commit()
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen.id, items[2].id)
        self.assertFalse(s.active)
        self.assertIsNone(s.commit())

        s.step(-1, items)
        self.assertEqual(s.index, 2)
        s.reset()
        self.assertFalse(s.active)

        # Verify pure trigger chord helper (never hijacks Ctrl+Scroll zoom!)
        from cursor_me.wheel_clip import _is_trigger_held
        self.assertTrue(_is_trigger_held("alt", False, False, False, True, False))
        self.assertFalse(_is_trigger_held("alt", False, False, True, True, False))
        self.assertFalse(_is_trigger_held("alt", False, False, False, True, True))
        self.assertTrue(_is_trigger_held("shift_alt", False, False, False, True, True))
        self.assertTrue(_is_trigger_held("rmb", False, True, False, False, False))
        self.assertTrue(_is_trigger_held("lmb", True, False, False, False, False))
        self.assertFalse(_is_trigger_held("lmb", True, False, True, False, False))

        # Verify strict editable-area gate refuses desktop/explorer/shell and accepts real text targets
        from cursor_me.clipboard_vault import classify_paste_window_class
        for blocked in ("Progman", "WorkerW", "Shell_TrayWnd", "SysListView32", "CabinetWClass", "DirectUIHWND", ""):
            self.assertEqual(classify_paste_window_class(blocked, has_caret=False), "blocked", blocked)
        for ok_cls in ("Edit", "RichEditD2DPT", "ComboBox", "ConsoleWindowClass", "CASCADIA_HOSTING_WINDOW_CLASS"):
            self.assertEqual(classify_paste_window_class(ok_cls, has_caret=False), "ok", ok_cls)
        self.assertEqual(classify_paste_window_class("Chrome_WidgetWin_1", has_caret=False), "unknown")
        self.assertEqual(classify_paste_window_class("Chrome_WidgetWin_1", has_caret=True), "ok")
        self.assertEqual(classify_paste_window_class("DirectUIHWND", has_caret=True), "ok")

    def test_licensing_store_and_service_ctrl_safety(self) -> None:
        from cursor_me.licensing import LicenseStore, generate_license_key, mask_license_key, validate_license_key
        from cursor_me.service_ctrl import _redact_cmdline, control_service
        from cursor_me.messages import StatusMessages

        key = generate_license_key("PRO", "AB12")
        ok, tier, err = validate_license_key(key)
        self.assertTrue(ok, err)
        self.assertEqual(tier, "pro")
        self.assertFalse(validate_license_key("CME-PRO-AB12-0000")[0])
        self.assertTrue(mask_license_key(key).startswith("CME-PRO-••••-"))

        with tempfile.TemporaryDirectory() as td:
            ls = LicenseStore(path=Path(td) / "license.json")
            self.assertEqual(ls.get_status()["plan"], "unlicensed")
            self.assertFalse(ls.sign_in("not-an-email")[0])
            ok_s, _ = ls.sign_in("user@example.com", "Alex", key)
            self.assertTrue(ok_s)
            self.assertEqual(LicenseStore(path=Path(td) / "license.json").get_status()["plan"], "pro")
            ls.set_onboarding_completed(True)
            self.assertTrue(LicenseStore(path=Path(td) / "license.json").get_status()["onboarding_completed"])
            ls.sign_out()
            self.assertEqual(ls.get_status()["plan"], "unlicensed")
            self.assertTrue(ls.get_status()["onboarding_completed"])
            ok_t, _ = ls.start_trial()
            self.assertTrue(ok_t)
            self.assertEqual(ls.get_status()["trial_days_left"], 7)

        # Protected OS service & bad service names MUST be refused
        self.assertFalse(control_service("RpcSs", "stop")[0])
        self.assertFalse(control_service("Dnscache", "restart")[0])
        self.assertFalse(control_service("bad;cmd&name", "stop")[0])
        red = _redact_cmdline(["app.exe", "--token=sk-1234567890abcdef"])
        self.assertNotIn("sk-1234567890abcdef", red)
        self.assertIn("[redacted]", red)

        # StatusMessages replaces jokes cleanly
        sm = StatusMessages()
        self.assertIn("monitoring", sm.get("startup"))

    def test_beta_tools_about_updates_and_bug_report_scrub(self) -> None:
        from cursor_me.beta_tools import build_bug_report, check_app_updates, get_about_and_license_info
        from cursor_me.licensing import LicenseStore

        with tempfile.TemporaryDirectory() as td:
            ls = LicenseStore(path=Path(td) / "license.json")
            about = get_about_and_license_info(ls, elevated_admin=True)
            self.assertEqual(about["publisher"], "ghanshyamnishad.me")
            self.assertIn("ghanshyamnishad.me", about["copyright"])
            self.assertEqual(about["channel"], "early-beta")

            rep = build_bug_report(
                summary="Crash with token=sk-1234567890abcdef",
                steps="used key CME-PRO-AB12-9F2A",
                area="cursor",
                severity="high",
                include_logs=False,
                license_store=ls,
            )
            self.assertTrue(rep["ok"])
            self.assertNotIn("sk-1234567890abcdef", rep["report_text"])
            self.assertNotIn("CME-PRO-AB12-9F2A", rep["report_text"])
            self.assertIn("[redacted]", rep["report_text"])
            Path(rep["path"]).unlink(missing_ok=True)
            Path(rep["json_path"]).unlink(missing_ok=True)

        bad_u = check_app_updates(update_url="http://insecure.example/v.json")
        self.assertFalse(bad_u["ok"])
        self.assertEqual(bad_u["status"], "invalid_url")

    def test_bundled_macos_theme_assets_and_credits(self) -> None:
        from cursor_me.theme_installer import CURSOR_THEME_CREDIT, THEME_SLOTS, _find_bundled_theme_dir

        self.assertEqual(len(THEME_SLOTS), 17)
        for author in ("jimmyxd2", "antiden", "mac-cursors.netlify.app"):
            self.assertIn(author, CURSOR_THEME_CREDIT)
        tdir = _find_bundled_theme_dir()
        self.assertIsNotNone(tdir)
        for _, fname in THEME_SLOTS:
            self.assertTrue((tdir / fname).is_file(), f"missing bundled cursor {fname}")

    def test_singleton_and_autoreload_helpers(self) -> None:
        import os
        import tempfile
        import uuid
        from pathlib import Path
        from unittest import mock
        from cursor_me import singleton

        sig = singleton.compute_code_signature()
        self.assertIn("app.py", sig)
        ok, err = singleton.validate_python_sources()
        self.assertTrue(ok, f"Unexpected syntax error: {err}")

        # Verify broken code is caught cleanly by validate_python_sources
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "broken.py"
            bad.write_text("def oops(:\n  pass\n", encoding="utf-8")
            ok_bad, err_bad = singleton.validate_python_sources(Path(tmp))
            self.assertFalse(ok_bad)
            self.assertIn("broken.py", err_bad)

            inst_p = Path(tmp) / "instance.json"
            with mock.patch.object(singleton, "INSTANCE_FILE", inst_p):
                singleton.write_instance_info("http://127.0.0.1:9999/?t=abc", "abc", "sig1")
                info = singleton.read_instance_info()
                self.assertEqual(info["pid"], os.getpid())
                self.assertEqual(info["code_sig"], "sig1")
                singleton.clear_instance_info(pid=999999)
                self.assertTrue(inst_p.exists())
                singleton.clear_instance_info(pid=os.getpid())
                self.assertFalse(inst_p.exists())

        if os.name == "nt":
            mname = f"Local\\cursor_me_Test_{uuid.uuid4().hex}"
            l1 = singleton.SingleInstanceLock(mname)
            l2 = singleton.SingleInstanceLock(mname)
            self.assertTrue(l1.try_acquire())
            try:
                self.assertFalse(l2.try_acquire())
            finally:
                l1.release()
            self.assertTrue(l2.try_acquire())
            l2.release()

    def test_link_tools_downloads_sentinel_and_spotlight(self) -> None:
        import tempfile
        import zipfile
        from pathlib import Path
        from cursor_me.downloads_watch import DownloadsSentinel, inspect_downloaded_file
        from cursor_me.link_tools import _is_safe_public_host, clean_tracking_url, is_shortener_url
        from cursor_me.spotlight import COMMANDS, SpotlightLauncher

        cleaned, n = clean_tracking_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=abc123&utm_source=share&fbclid=xyz")
        self.assertEqual(n, 3)
        self.assertIn("v=dQw4w9WgXcQ", cleaned)
        self.assertNotIn("utm_source", cleaned)
        self.assertNotIn("fbclid", cleaned)
        self.assertNotIn("si=", cleaned)
        self.assertEqual(clean_tracking_url("hello world"), ("hello world", 0))

        self.assertTrue(is_shortener_url("https://bit.ly/3xyz"))
        self.assertFalse(is_shortener_url("https://github.com/openai"))
        self.assertFalse(_is_safe_public_host("127.0.0.1"))
        self.assertFalse(_is_safe_public_host("192.168.1.1"))
        self.assertFalse(_is_safe_public_host("localhost"))
        self.assertFalse(_is_safe_public_host("hidden.onion"))

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            # Pre-existing file ignored on prime
            old = td / "existing.exe"
            old.write_bytes(b"MZ" + b"\x00" * 30)
            sent = DownloadsSentinel(td)
            sent.prime()
            self.assertEqual(sent.poll(), [])

            # Partial download ignored
            (td / "big.crdownload").write_bytes(b"MZ" + b"\x00" * 20)
            self.assertEqual(sent.poll(), [])

            # Double extension -> danger
            dbl = td / "invoice.pdf.exe"
            dbl.write_bytes(b"MZ" + b"\x00" * 20)
            # Disguised PE inside .png -> danger
            fake_img = td / "photo.png"
            fake_img.write_bytes(b"MZ" + b"\x00" * 20)
            # Clean zip vs zip containing script
            ok_zip = td / "notes.zip"
            with zipfile.ZipFile(ok_zip, "w") as zf:
                zf.writestr("readme.txt", "hello")
            bad_zip = td / "crack.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("install.ps1", "Write-Host 1")

            self.assertEqual(inspect_downloaded_file(dbl).severity, "danger")
            self.assertEqual(inspect_downloaded_file(fake_img).severity, "danger")
            self.assertEqual(inspect_downloaded_file(ok_zip).severity, "ok")
            self.assertEqual(inspect_downloaded_file(bad_zip).severity, "warn")

            found = {f.filename: f.severity for f in sent.poll()}
            self.assertEqual(found["invoice.pdf.exe"], "danger")
            self.assertEqual(found["photo.png"], "danger")
            self.assertEqual(found["notes.zip"], "ok")
            self.assertEqual(found["crack.zip"], "warn")
            self.assertNotIn("existing.exe", found)
            # Subsequent poll doesn't repeat-whisper
            self.assertEqual(sent.poll(), [])

        self.assertTrue(callable(SpotlightLauncher))
        cmd_names = {c[0] for c in COMMANDS}
        for need in ("scan", "lock", "ads", "adult", "clean", "chip", "pro", "quit"):
            self.assertIn(need, cmd_names)

        # Verify adaptive idle-power modes and lazy UIA reader start cold (0MB)
        from cursor_me.idle_power import MODE_ACTIVE, MODE_QUIET, MODE_SLEEP, get_idle_seconds, get_power_mode
        from cursor_me.selection_watch import WarmUiaReader

        self.assertEqual(get_power_mode(2.0), MODE_ACTIVE)
        self.assertEqual(get_power_mode(25.0), MODE_QUIET)
        self.assertEqual(get_power_mode(120.0), MODE_SLEEP)
        self.assertGreaterEqual(get_idle_seconds(), 0.0)
        wr = WarmUiaReader(idle_unload_s=1.0)
        self.assertFalse(wr.is_warm)
        self.assertFalse(wr.maybe_unload_idle())

    def test_geoip_map_and_traffic_report_serialization(self) -> None:
        from cursor_me.geoip import GeoInfo, GeoIpResolver, _is_public_ip
        from cursor_me.studio_server import _serialize_snapshot

        self.assertFalse(_is_public_ip("127.0.0.1"))
        self.assertFalse(_is_public_ip("192.168.1.1"))
        self.assertTrue(_is_public_ip("1.1.1.1"))

        resolver = GeoIpResolver()
        # Seed cache directly so test stays 100% offline
        resolver._cache["1.1.1.1"] = GeoInfo("1.1.1.1", -33.87, 151.21, "Australia", "AU", "Sydney", "Cloudflare", "Cloudflare")
        resolver._home = GeoInfo("self", 19.07, 72.87, "India", "IN", "Mumbai", "LocalISP", "LocalISP")
        got = resolver.lookup_many(["1.1.1.1", "192.168.1.1"])
        self.assertIn("1.1.1.1", got)
        self.assertNotIn("192.168.1.1", got)

        mon = CursorMeMonitor(enable_dns=False, enable_window_watch=False)
        try:
            mon.inject_simulated_attack_link()
            snap = mon.get_snapshot()
            data = _serialize_snapshot(
                snap,
                {"whisper_style": "chip"},
                {"fw_rules": [{"kind": "ip", "target": "1.1.1.1"}]},
                geo_resolver=resolver,
            )
            self.assertEqual(data["world_home"]["city"], "Mumbai")
            self.assertIn("world_stats", data)
            self.assertIn("outbound", data["world_stats"])
            self.assertIn("blocked", data["world_stats"])
            self.assertTrue(any(a["cc"] == "SIM" and a["state_key"] == "danger" for a in data["world_arcs"]))
            self.assertIsInstance(data["traffic_report"], list)
            self.assertIsInstance(data["country_summary"], list)

            seen_lvls = set()
            for _ in range(40):
                al, wtxt, lvl_k, pulse_s = mon.inject_random_sim_drill()
                self.assertIsNotNone(al)
                self.assertTrue(al.simulated)
                self.assertTrue(bool(wtxt))
                self.assertIn(lvl_k, ("low", "medium", "high", "critical"))
                self.assertGreaterEqual(pulse_s, 3.0)
                seen_lvls.add(lvl_k)
            self.assertGreaterEqual(len(seen_lvls), 3)
        finally:
            mon.close()

    def test_auto_solve_guards_and_inspector_import(self) -> None:
        from unittest import mock
        from cursor_me.alert_inspector import AlertInspector
        from cursor_me.auto_solve import AutoSolver, _extract_clean_domain

        # Never block allowlisted safe sites, RFC2606 .example, localhost, or raw IPs
        self.assertEqual(_extract_clean_domain("https://github.com/openai"), "")
        self.assertEqual(_extract_clean_domain("https://www.google.com/search?q=1"), "")
        self.assertEqual(_extract_clean_domain("https://paypa1-login.example/verify"), "")
        self.assertEqual(_extract_clean_domain("http://192.168.1.1/admin"), "")
        self.assertEqual(_extract_clean_domain("https://paypa1-verify.com/login"), "paypa1-verify.com")

        solver = AutoSolver(cooldown_s=60.0)
        # [SIM] drills NEVER invoke real firewall lockdown or hosts edits
        with mock.patch("cursor_me.auto_solve.enable_lockdown") as mock_ld:
            sim_out = solver.handle_alert("tor_detected", "CRITICAL", "[SIM] tor", "drill", simulated=True, enabled=True)
            self.assertFalse(sim_out.acted)
            self.assertEqual(sim_out.kind, "sim")
            mock_ld.assert_not_called()

        # Disabled toggle never acts
        off_out = solver.handle_alert("tor_detected", "CRITICAL", "real tor", "9050", simulated=False, enabled=False)
        self.assertFalse(off_out.acted)

        # Real critical threat auto-seals lockdown (mocked cleanly, zero PC changes!)
        fake_res = mock.Mock(ok=True, message="sealed")
        with mock.patch("cursor_me.auto_solve.is_admin", return_value=True), \
             mock.patch("cursor_me.auto_solve.get_lockdown_status", return_value=False), \
             mock.patch("cursor_me.auto_solve.enable_lockdown", return_value=fake_res) as mock_ld:
            out = solver.handle_alert("tor_detected", "CRITICAL", "tor port 9050", "real", simulated=False, enabled=True)
            self.assertTrue(out.acted)
            self.assertEqual(out.kind, "lockdown")
            mock_ld.assert_called_once()

        # Real phishing link auto-blocks domain (mocked cleanly)
        with mock.patch("cursor_me.auto_solve.add_autoblock_domain", return_value=(True, "auto-blocked paypa1-verify.com")) as mock_blk:
            out2 = solver.handle_bad_link_text("https://paypa1-verify.com/login", enabled=True)
            self.assertTrue(out2.acted)
            self.assertEqual(out2.kind, "domain_block")
            mock_blk.assert_called_once_with("paypa1-verify.com")

        self.assertTrue(callable(AlertInspector))

    def test_firewall_rules_validation_and_mocked_ops(self) -> None:
        import tempfile
        from pathlib import Path
        from unittest import mock
        from cursor_me import firewall_rules as fw

        # Safety validation guards
        self.assertEqual(fw._valid_ip_or_cidr("127.0.0.1"), "")
        self.assertEqual(fw._valid_ip_or_cidr("0.0.0.0/0"), "")
        self.assertEqual(fw._valid_ip_or_cidr("93.184.216.34"), "93.184.216.34")
        self.assertEqual(fw._valid_ip_or_cidr("198.51.100.0/24"), "198.51.100.0/24")
        self.assertEqual(fw._valid_port("0"), "")
        self.assertEqual(fw._valid_port("99999"), "")
        self.assertEqual(fw._valid_port("4444"), "4444")
        self.assertEqual(fw._valid_port("9000-9150"), "9000-9150")
        self.assertEqual(fw._safe_exe_path(r"C:\Windows\System32\svchost.exe"), "")
        self.assertEqual(fw._safe_exe_path(r"C:\Windows\explorer.exe"), "")
        self.assertTrue(fw._safe_exe_path(r"C:\Tools\sketchy.exe").endswith("sketchy.exe"))
        self.assertEqual(fw._valid_domain("google.com"), "")
        self.assertEqual(fw._valid_domain("https://evil-tracker.net/path"), "evil-tracker.net")

        with tempfile.TemporaryDirectory() as tmp:
            meta = Path(tmp) / "fw.json"
            hosts = Path(tmp) / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            with mock.patch.object(fw, "RULES_META_FILE", meta), \
                 mock.patch.object(fw, "_HOSTS_PATH", hosts), \
                 mock.patch.object(fw, "is_admin", return_value=True), \
                 mock.patch.object(fw, "flush_dns_cache"), \
                 mock.patch.object(fw, "run_hidden_cmd", return_value="Ok.") as mock_cmd:
                ok_ip, _ = fw.add_firewall_rule("ip", "198.51.100.42", direction="both")
                self.assertTrue(ok_ip)
                self.assertEqual(mock_cmd.call_count, 2)

                ok_div, _ = fw.add_firewall_rule("divert", "evil-tracker.net", sink_ip="0.0.0.0")
                self.assertTrue(ok_div)
                self.assertIn("0.0.0.0 evil-tracker.net", hosts.read_text(encoding="utf-8"))

                rules = fw.list_all_rules()
                self.assertEqual(len(rules), 2)
                self.assertTrue(any(r["kind"] == "ip" for r in rules))
                self.assertTrue(any(r["kind"] == "divert" for r in rules))

                ok_clr, _ = fw.clear_all_custom_rules()
                self.assertTrue(ok_clr)
                self.assertEqual(fw.list_all_rules(), [])
                self.assertIn("127.0.0.1 localhost", hosts.read_text(encoding="utf-8"))

    def test_bandwidth_spike_pulses_cursor_without_popup(self) -> None:
        from unittest import mock
        pulses: list[tuple[str, float]] = []
        whispers: list[str] = []
        alerts: list[object] = []
        mon = CursorMeMonitor(
            enable_dns=False,
            enable_window_watch=False,
            on_alert=alerts.append,
            on_whisper=lambda txt, _g: whispers.append(txt),
            on_pulse=lambda k, d: pulses.append((k, d)),
        )
        try:
            with mock.patch("cursor_me.monitor.psutil.net_io_counters") as m_io, \
                 mock.patch.object(mon._bw_tracker, "update", return_value=(1200.0, 9500.0, True)):
                m_io.return_value = mock.Mock(bytes_sent=100, bytes_recv=200)
                mon._poll_bandwidth(1234.0)
            self.assertEqual(len(pulses), 1)
            self.assertEqual(pulses[0][0], "scan")
            self.assertEqual(whispers, [])
            self.assertEqual(alerts, [])
            self.assertEqual(mon.get_snapshot().active_alert_count, 0)
        finally:
            mon.close()

    def test_github_release_updater_and_service_cache(self) -> None:
        import io
        import json
        from unittest import mock
        from cursor_me.beta_tools import _parse_ver, check_app_updates
        from cursor_me.service_ctrl import get_cached_pid_service_map, invalidate_service_map_cache

        self.assertGreater(_parse_ver("1.0.0"), _parse_ver("1.0.0-beta.2"))
        self.assertGreater(_parse_ver("v1.0.0-beta.2"), _parse_ver("1.0.0-beta.1"))

        gh_payload = json.dumps({
            "tag_name": "v1.0.0-beta.2",
            "body": "## What's new\n- Faster polling\n- Transparent icon",
            "html_url": "https://github.com/Ghanshy3119S/cursor.me/releases/tag/v1.0.0-beta.2",
            "assets": [
                {"name": "cursor.me.exe", "browser_download_url": "https://github.com/Ghanshy3119S/cursor.me/releases/download/v1.0.0-beta.2/cursor.me.exe"},
                {"name": "cursor.me-Setup.exe", "browser_download_url": "https://github.com/Ghanshy3119S/cursor.me/releases/download/v1.0.0-beta.2/cursor.me-Setup.exe"},
            ],
        }).encode("utf-8")

        class _FakeResp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): self.close()

        with mock.patch("urllib.request.urlopen", return_value=_FakeResp(gh_payload)):
            res = check_app_updates(current_version="1.0.0-beta.1")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "update_available")
        self.assertEqual(res["latest"], "1.0.0-beta.2")
        self.assertTrue(res["download_url"].endswith("cursor.me-Setup.exe"))
        self.assertEqual(res["website"], "https://ghanshyamnishad.me/tools/cursor.me")

        # TTL cache avoids repeated 165ms SCM scans
        invalidate_service_map_cache()
        with mock.patch("cursor_me.service_ctrl.map_pids_to_services", return_value={42: ["TestSvc"]}) as m_scan:
            a = get_cached_pid_service_map(ttl_s=30.0)
            b = get_cached_pid_service_map(ttl_s=30.0)
            self.assertEqual(a, {42: ["TestSvc"]})
            self.assertEqual(b, {42: ["TestSvc"]})
            self.assertEqual(m_scan.call_count, 1)
            invalidate_service_map_cache()
            get_cached_pid_service_map(ttl_s=30.0)
            self.assertEqual(m_scan.call_count, 2)


if __name__ == "__main__":
    unittest.main()
