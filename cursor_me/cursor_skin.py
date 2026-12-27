"""cursor.me Precision Comet cursor engine with distinct state motions & seamless SDF morphs.

Signature shape: 04 precision comet chevron (4x supersampled smooth quadratic-Bézier).
Distinct motions:
- OFFLINE  : 100% real system default cursor (e.g. MacOS Pack or Windows aero_arrow)
- IDLE_NET : Matte carbon chevron + ONE calm gliding comet bead (blue -> iris -> champagne)
- GOOD     : Matte carbon chevron + warm calm gliding bead (champagne -> mint -> sky)
- SCANNING : Twin opposing racing beads (180° apart) + subtle inner horizontal scan shimmer
- DANGER   : Rose-carbon tint + breathing crimson rim + fast twin alert beads + sharp tip beacon
- HEALING  : Smooth clockwise emerald surge brightening the contour
- LOCKDOWN : Steel-obsidian chevron + steady anchor edges + calm slow crimson/silver bead

Enter/exit transitions use a hotspot-pinned Euclidean Signed Distance Field (SDF) liquid morph
so the default system cursor and 04 comet flow as ONE single solid silhouette with zero
double-vision and zero tip jump!
"""

from __future__ import annotations

import atexit
import ctypes
import math
import os
import struct
import threading
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

from .config import CURSORS_DIR

if os.name == "nt":
    import winreg

CURSOR_OFFLINE = "OFFLINE"
CURSOR_IDLE_NET = "IDLE_NET"
CURSOR_GOOD = "GOOD"
CURSOR_SCANNING = "SCANNING"
CURSOR_HEALING = "HEALING"
CURSOR_DANGER = "DANGER"
CURSOR_LOCKDOWN = "LOCKDOWN"

VALID_CURSOR_STYLES = ("comet",)

_OCR_NORMAL = 32512
_IMAGE_CURSOR = 2
_LR_LOADFROMFILE = 0x0010
_SPI_SETCURSORS = 0x0057

# Every standard Win32 cursor slot paired with its natural comet travel axis
_CURSOR_SLOTS: tuple[tuple[str, int, str], ...] = (
    ("IBeam",       32513, "vertical"),
    ("Hand",        32649, "radial"),
    ("Wait",        32514, "radial"),
    ("Crosshair",   32515, "radial"),
    ("UpArrow",     32516, "radial"),
    ("SizeNWSE",    32642, "radial"),
    ("SizeNESW",    32643, "radial"),
    ("SizeWE",      32644, "horizontal"),
    ("SizeNS",      32645, "vertical"),
    ("SizeAll",     32646, "radial"),
    ("No",          32648, "radial"),
    ("AppStarting", 32650, "radial"),
    ("Help",        32651, "radial"),
)
_PRIMARY_SLOT_OCRS = {32513, 32649}  # IBeam (typing) & Hand (link hover) animate at full FPS

_MOOD_PALETTES: dict[str, tuple[tuple[int, int, int], ...]] = {
    CURSOR_IDLE_NET: ((147, 197, 253), (226, 217, 255), (253, 230, 138)),
    CURSOR_GOOD:     ((253, 230, 138), (167, 243, 208), (147, 197, 253)),
    CURSOR_SCANNING: ((56, 189, 248),  (165, 243, 252), (129, 140, 248)),
    CURSOR_HEALING:  ((52, 211, 153),  (167, 243, 208), (56, 189, 248)),
    CURSOR_DANGER:   ((251, 113, 133), (253, 164, 175), (244, 63, 94)),
    CURSOR_LOCKDOWN: ((226, 232, 240), (244, 63, 94),   (148, 163, 184)),
}

# Constant loop durations (seconds) — speed stays identical across 20 / 30 / 60 FPS!
_LOOP_DURATION_S: dict[str, float] = {
    CURSOR_IDLE_NET: 1.55,
    CURSOR_GOOD:     1.55,
    CURSOR_SCANNING: 0.85,
    CURSOR_HEALING:  1.05,
    CURSOR_DANGER:   0.82,
    CURSOR_LOCKDOWN: 1.80,
}

# Pre-rendered unique frames per state kept modest so RAM stays < ~1.5 MB even at 60 FPS
_FPS_FRAME_MAP: dict[int, dict[str, int]] = {
    20: {CURSOR_IDLE_NET: 24, CURSOR_GOOD: 24, CURSOR_SCANNING: 18, CURSOR_HEALING: 18, CURSOR_DANGER: 18, CURSOR_LOCKDOWN: 24},
    30: {CURSOR_IDLE_NET: 36, CURSOR_GOOD: 36, CURSOR_SCANNING: 24, CURSOR_HEALING: 24, CURSOR_DANGER: 24, CURSOR_LOCKDOWN: 32},
    60: {CURSOR_IDLE_NET: 54, CURSOR_GOOD: 54, CURSOR_SCANNING: 36, CURSOR_HEALING: 36, CURSOR_DANGER: 36, CURSOR_LOCKDOWN: 42},
}
VALID_CURSOR_FPS = (20, 30, 60)

_FRAME_COUNTS: dict[str, tuple[int, float]] = {
    k: (v, _LOOP_DURATION_S[k] / v) for k, v in _FPS_FRAME_MAP[30].items()
}

_OFFLINE_EXPLICIT_PROCS: set[str] = {
    "explorer.exe",
    "notepad.exe",
    "calc.exe",
    "calculatorapp.exe",
    "mspaint.exe",
    "taskmgr.exe",
    "systemsettings.exe",
    "applicationframehost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "lockapp.exe",
    "textinputhost.exe",
    "snippingtool.exe",
    "screenclippinghost.exe",
    "control.exe",
    "mmc.exe",
    "regedit.exe",
    "wordpad.exe",
    "photosapp.exe",
    "microsoft.photos.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "dwm.exe",
}

_BROWSER_PROCS: set[str] = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "zen.exe",
    "tor.exe",
}

_NETWORK_PROCS: set[str] = _BROWSER_PROCS | {
    "discord.exe",
    "slack.exe",
    "teams.exe",
    "ms-teams.exe",
    "telegram.exe",
    "whatsapp.exe",
    "spotify.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "code.exe",
    "cursor.exe",
    "antigravity.exe",
    "outlook.exe",
    "thunderbird.exe",
    "zoom.exe",
    "postman.exe",
    "filezilla.exe",
    "qbittorrent.exe",
}


def is_browser_foreground_app(proc_name: str, window_title: str = "") -> bool:
    """True only for interactive web browsers (excludes IDEs, chats, and cursor.me's own UI)."""
    low = (proc_name or "").strip().lower()
    if low not in _BROWSER_PROCS:
        return False
    if (window_title or "").strip().lower() == "cursor.me":
        return False
    return True


def get_user_cursor_size() -> int:
    if os.name != "nt":
        return 32
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors") as key:
            val, _ = winreg.QueryValueEx(key, "CursorBaseSize")
            size = int(val)
            if 16 <= size <= 128:
                return size
    except Exception:
        pass
    try:
        cx = int(ctypes.windll.user32.GetSystemMetrics(13))
        if 16 <= cx <= 128:
            return cx
    except Exception:
        pass
    return 32


def is_network_foreground_app(
    proc_name: str,
    pid: int = 0,
    external_pids: set[int] | tuple[int, ...] = (),
) -> bool:
    low = (proc_name or "").strip().lower()
    if not low:
        return False
    if low in _OFFLINE_EXPLICIT_PROCS:
        return False
    if low in _NETWORK_PROCS:
        return True
    if pid and pid in external_pids:
        return True
    return False


def _quad(p0: tuple[float, float], p1: tuple[float, float], p2: tuple[float, float], steps: int = 8) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        pts.append((
            mt * mt * p0[0] + 2 * mt * t * p1[0] + t * t * p2[0],
            mt * mt * p0[1] + 2 * mt * t * p1[1] + t * t * p2[1],
        ))
    return pts


def _comet_points(canvas_px: int) -> list[tuple[float, float]]:
    """Ultra-slender geometric 04 precision chevron with silky rounded fillets."""
    s = canvas_px / 34.0
    ox, oy = 1.5 * s, 1.0 * s

    def P(x: float, y: float) -> tuple[float, float]:
        return (ox + x * s, oy + y * s)

    pts: list[tuple[float, float]] = [P(1.4, 1.0), P(1.4, 21.0)]
    pts.extend(_quad(P(1.4, 21.0), P(1.5, 22.3), P(2.7, 21.4), 6))
    pts.append(P(7.0, 17.8))
    pts.extend(_quad(P(7.0, 17.8), P(7.9, 17.1), P(9.0, 17.2), 6))
    pts.append(P(15.6, 17.5))
    pts.extend(_quad(P(15.6, 17.5), P(17.0, 17.5), P(16.0, 16.3), 6))
    pts.append(P(2.4, 0.8))
    pts.extend(_quad(P(2.4, 0.8), P(1.4, -0.1), P(1.4, 1.0), 6))
    return pts


def _lerp_rgb(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(round(c1[0] + (c2[0] - c1[0]) * t)),
        int(round(c1[1] + (c2[1] - c1[1]) * t)),
        int(round(c1[2] + (c2[2] - c1[2]) * t)),
    )


def _sample_palette(pal: tuple[tuple[int, int, int], ...], u: float) -> tuple[int, int, int]:
    u = u % 1.0
    n = len(pal)
    pos = u * n
    i0 = int(pos) % n
    return _lerp_rgb(pal[i0], pal[(i0 + 1) % n], pos - int(pos))


def _perimeter_sample(pts: list[tuple[float, float]], start_frac: float, span_frac: float, steps: int = 38) -> list[tuple[float, float]]:
    closed = pts + [pts[0]]
    lens = [math.hypot(closed[i + 1][0] - closed[i][0], closed[i + 1][1] - closed[i][1]) for i in range(len(pts))]
    total = sum(lens)
    if total <= 0:
        return []

    def _at(dist: float) -> tuple[float, float]:
        d = dist % total
        acc = 0.0
        for i, sl in enumerate(lens):
            if d <= acc + sl or i == len(lens) - 1:
                t = (d - acc) / max(sl, 1e-6)
                x0, y0 = closed[i]
                x1, y1 = closed[i + 1]
                return (x0 + (x1 - x0) * t, y0 + (y1 - y0) * t)
            acc += sl
        return closed[0]

    return [_at((start_frac + span_frac * (i / max(1, steps - 1))) * total) for i in range(steps)]


def _draw_comet_trail(
    layer: Image.Image,
    pts: list[tuple[float, float]],
    start_frac: float,
    span_frac: float,
    pal: tuple[tuple[int, int, int], ...],
    width: int,
    bead_r: int,
    alpha_scale: float = 1.0,
) -> None:
    arc = _perimeter_sample(pts, start_frac, span_frac, steps=38)
    if len(arc) < 2:
        return
    gd = ImageDraw.Draw(layer)
    for i in range(len(arc) - 1):
        u = i / max(1, len(arc) - 2)
        rgb = _sample_palette(pal, u)
        alpha = int(round(255 * alpha_scale * (u ** 1.35)))
        gd.line([arc[i], arc[i + 1]], fill=(*rgb, alpha), width=width)
    hx, hy = arc[-1]
    gd.ellipse((hx - bead_r, hy - bead_r, hx + bead_r, hy + bead_r), fill=(255, 255, 255, int(255 * alpha_scale)))


def _draw_stock_white_arrow(sw: int) -> Image.Image:
    """Clean white fallback matching Windows aero_arrow for smooth morphing into/out of comet."""
    k = sw / 34.0
    pts = [
        (2.8 * k, 1.8 * k), (2.8 * k, 21.8 * k), (7.5 * k, 17.6 * k),
        (10.8 * k, 24.4 * k), (13.4 * k, 23.1 * k), (10.1 * k, 16.4 * k),
        (16.6 * k, 16.4 * k),
    ]
    out = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    d.polygon(pts, fill=(255, 255, 255, 255))
    d.line(pts + [pts[0]], fill=(20, 20, 24, 255), width=max(2, int(round(0.9 * (sw / 32.0)))))
    return out


def render_cursor_frame(
    state_key: str,
    frame_idx: int,
    size: int = 32,
    style: str = "comet",
    total_frames: int | None = None,
) -> Image.Image:
    """Render one distinct 4x-supersampled Precision Comet animation frame."""
    del style
    ss = 4
    sw = size * ss
    if state_key == CURSOR_OFFLINE:
        return _draw_stock_white_arrow(sw).resize((size, size), Image.Resampling.LANCZOS)

    total = total_frames or _FRAME_COUNTS.get(state_key, (36, 0.043))[0]
    phase = (frame_idx % total) / max(total, 1)
    wave = 0.5 + 0.5 * math.sin(phase * 2.0 * math.pi)
    pal = _MOOD_PALETTES.get(state_key, _MOOD_PALETTES[CURSOR_IDLE_NET])

    pts = _comet_points(sw)
    closed = pts + [pts[0]]
    k = sw / 34.0

    mask = Image.new("L", (sw, sw), 0)
    ImageDraw.Draw(mask).polygon(pts, fill=255)

    out = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))

    # Subtle optical drop shadow
    sh_alpha = mask.filter(ImageFilter.GaussianBlur(radius=1.1 * ss)).point(lambda p: int(p * 0.36))
    shadow = Image.new("RGBA", (sw, sw), (0, 0, 0, 255))
    shadow.putalpha(sh_alpha)
    out.alpha_composite(shadow, (int(0.25 * ss), int(0.65 * ss)))

    # Interior fill & state-specific inner motion
    if state_key == CURSOR_DANGER:
        # Deep rose-obsidian core pulsing softly
        r_val = int(26 + 22 * wave)
        body = Image.new("RGBA", (sw, sw), (r_val, 9, 14, 255))
        # Subtle inner alert wave bar
        scan = Image.new("RGBA", (sw, sw), (255, 60, 90, 0))
        sy = (0.05 + phase * 0.85) * sw
        ImageDraw.Draw(scan).line([(0, sy), (sw, sy)], fill=(251, 113, 133, 95), width=max(3, int(2.2 * k)))
        body = Image.alpha_composite(body, scan.filter(ImageFilter.GaussianBlur(radius=1.0 * ss)))
    elif state_key == CURSOR_SCANNING:
        body = Image.new("RGBA", (sw, sw), (10, 16, 26, 255))
        # Sweeping cyan horizontal radar scan bar strictly inside the chevron!
        sy = (-0.1 + phase * 1.1) * sw
        scan = Image.new("RGBA", (sw, sw), (56, 189, 248, 0))
        sd = ImageDraw.Draw(scan)
        sd.line([(0, sy), (sw, sy)], fill=(125, 211, 252, 200), width=max(3, int(1.6 * k)))
        sd.line([(0, sy + 2.2 * k), (sw, sy + 2.2 * k)], fill=(56, 189, 248, 90), width=max(4, int(3.0 * k)))
        body = Image.alpha_composite(body, scan.filter(ImageFilter.GaussianBlur(radius=0.8 * ss)))
    elif state_key == CURSOR_HEALING:
        g_val = int(16 + 18 * wave)
        body = Image.new("RGBA", (sw, sw), (9, g_val + 8, 18, 255))
    elif state_key == CURSOR_LOCKDOWN:
        body = Image.new("RGBA", (sw, sw), (15, 16, 21, 255))
        # Subtle horizontal shield bar across center
        ImageDraw.Draw(body).line([(2.0 * k, 11.5 * k), (12.0 * k, 11.5 * k)], fill=(244, 63, 94, 70), width=max(2, int(0.8 * k)))
    else:
        # Signature matte carbon core (IDLE_NET / GOOD)
        body = Image.new("RGBA", (sw, sw), (13, 13, 16, 255))
        # Whisper-quiet spine line
        ImageDraw.Draw(body).line([(2.9 * k, 2.2 * k), (8.2 * k, 17.0 * k)], fill=(255, 255, 255, 28), width=max(2, int(0.55 * k)))

    clipped = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    clipped.paste(body, (0, 0), mask)
    out = Image.alpha_composite(out, clipped)

    # Base hairline border
    rim_w = max(4, int(round(1.05 * ss)))
    if state_key == CURSOR_DANGER:
        base_rim = (244, 63, 94, int(130 + 95 * wave))
    elif state_key == CURSOR_SCANNING:
        base_rim = (56, 189, 248, 105)
    elif state_key == CURSOR_HEALING:
        base_rim = (52, 211, 153, 135)
    elif state_key == CURSOR_LOCKDOWN:
        base_rim = (226, 232, 240, 120)
    else:
        base_rim = (255, 255, 255, 92)

    base_border = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    ImageDraw.Draw(base_border).line(closed, fill=base_rim, width=rim_w, joint="curve")
    out = Image.alpha_composite(out, base_border)

    # Distinct comet bead motion per state!
    glint = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    bead_r = max(2, int(round(0.95 * ss)))

    if state_key == CURSOR_SCANNING:
        # Twin opposing racing beads (180° apart) -> unmistakable scanner energy!
        _draw_comet_trail(glint, pts, phase, 0.24, pal, rim_w + ss // 2, bead_r)
        _draw_comet_trail(glint, pts, (phase + 0.5) % 1.0, 0.24, pal, rim_w + ss // 2, bead_r)
    elif state_key == CURSOR_DANGER:
        # High-speed twin rose spark comets + crisp pulsing rose tip beacon!
        _draw_comet_trail(glint, pts, (phase * 1.0) % 1.0, 0.22, pal, rim_w + ss // 2, bead_r)
        _draw_comet_trail(glint, pts, (phase + 0.5) % 1.0, 0.22, pal, rim_w + ss // 2, bead_r)
        tx, ty = pts[0]
        tr = int(round((1.15 + 0.45 * wave) * ss))
        ImageDraw.Draw(glint).ellipse((tx - tr, ty - tr, tx + tr, ty + tr), fill=(255, 228, 230, 255))
    elif state_key == CURSOR_HEALING:
        # Long smooth emerald clockwise healing sweep
        _draw_comet_trail(glint, pts, phase, 0.58, pal, rim_w + ss // 2, bead_r)
    elif state_key == CURSOR_LOCKDOWN:
        # Calm slow silver-crimson bead + subtle fixed tip anchor dot
        _draw_comet_trail(glint, pts, phase, 0.20, pal, rim_w + ss // 2, bead_r, alpha_scale=0.88)
        tx, ty = pts[0]
        ImageDraw.Draw(glint).ellipse((tx - bead_r, ty - bead_r, tx + bead_r, ty + bead_r), fill=(244, 63, 94, 240))
    else:
        # Signature ONLINE / GOOD: ONE calm luminous bead gliding seamlessly around the edge!
        _draw_comet_trail(glint, pts, phase, 0.30, pal, rim_w + ss // 2, bead_r)

    out = Image.alpha_composite(out, glint)
    return out.resize((size, size), Image.Resampling.LANCZOS)


def encode_cur_bytes(images: list[Image.Image], hotspot_x: int = 2, hotspot_y: int = 1) -> bytes:
    entries: list[bytes] = []
    blobs: list[bytes] = []
    offset = 6 + 16 * len(images)

    for img in images:
        rgba = img.convert("RGBA")
        w, h = rgba.size
        bmi = struct.pack("<IIIHHIIIIII", 40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
        raw = rgba.tobytes()
        xor = bytearray(w * h * 4)
        for y in range(h):
            src_row = (h - 1 - y) * w * 4
            dst_row = y * w * 4
            for x in range(w):
                si = src_row + x * 4
                di = dst_row + x * 4
                xor[di] = raw[si + 2]
                xor[di + 1] = raw[si + 1]
                xor[di + 2] = raw[si]
                xor[di + 3] = raw[si + 3]
        and_stride = ((w + 31) // 32) * 4
        blob = bmi + bytes(xor) + bytes(and_stride * h)
        blobs.append(blob)
        entries.append(
            struct.pack(
                "<BBBBHHII",
                w if w < 256 else 0,
                h if h < 256 else 0,
                0,
                0,
                int(hotspot_x),
                int(hotspot_y),
                len(blob),
                offset,
            )
        )
        offset += len(blob)

    return struct.pack("<HHH", 0, 2, len(images)) + b"".join(entries) + b"".join(blobs)


def _set_timer_res(enable: bool) -> None:
    if os.name != "nt":
        return
    try:
        if enable:
            ctypes.windll.winmm.timeBeginPeriod(1)
        else:
            ctypes.windll.winmm.timeEndPeriod(1)
    except Exception:
        pass


def _create_ram_hcursor(user32, img: Image.Image, size: int, hotspot_x: int = 2, hotspot_y: int = 1) -> int:
    """Create a Win32 HCURSOR directly in RAM (zero temp files, zero disk I/O)."""
    if os.name != "nt":
        return 0
    rgba = img.convert("RGBA")
    if rgba.size != (size, size):
        rgba = rgba.resize((size, size), Image.Resampling.LANCZOS)
    w, h = size, size
    raw = rgba.tobytes()
    # Bottom-up 32bpp BGRA bytes matching BITMAPINFOHEADER with positive height
    bgra = bytearray(w * h * 4)
    for y in range(h):
        src_row = (h - 1 - y) * w * 4
        dst_row = y * w * 4
        for x in range(w):
            si = src_row + x * 4
            di = dst_row + x * 4
            bgra[di] = raw[si + 2]
            bgra[di + 1] = raw[si + 1]
            bgra[di + 2] = raw[si]
            bgra[di + 3] = raw[si + 3]

    gdi32 = ctypes.windll.gdi32
    VP = ctypes.c_void_p
    gdi32.CreateDIBSection.argtypes = [VP, VP, ctypes.c_uint, VP, VP, ctypes.c_ulong]
    gdi32.CreateDIBSection.restype = VP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint, VP]
    gdi32.CreateBitmap.restype = VP
    gdi32.DeleteObject.argtypes = [VP]
    user32.GetDC.argtypes = [VP]
    user32.GetDC.restype = VP
    user32.ReleaseDC.argtypes = [VP, VP]
    user32.CreateIconIndirect.argtypes = [VP]
    user32.CreateIconIndirect.restype = VP

    class _BMI(ctypes.Structure):
        _fields_ = [
            ("biSize", ctypes.c_ulong), ("biWidth", ctypes.c_long), ("biHeight", ctypes.c_long),
            ("biPlanes", ctypes.c_ushort), ("biBitCount", ctypes.c_ushort),
            ("biCompression", ctypes.c_ulong), ("biSizeImage", ctypes.c_ulong),
            ("biXPelsPerMeter", ctypes.c_long), ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", ctypes.c_ulong), ("biClrImportant", ctypes.c_ulong),
        ]

    class _ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", ctypes.c_int), ("xHotspot", ctypes.c_ulong), ("yHotspot", ctypes.c_ulong),
            ("hbmMask", VP), ("hbmColor", VP),
        ]

    sdc = user32.GetDC(None)
    bmi = _BMI(ctypes.sizeof(_BMI), w, h, 1, 32, 0, len(bgra), 0, 0, 0, 0)
    bits = VP()
    hbm_color = gdi32.CreateDIBSection(sdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
    user32.ReleaseDC(None, sdc)
    if not hbm_color or not bits.value:
        if hbm_color:
            gdi32.DeleteObject(hbm_color)
        return 0
    ctypes.memmove(bits.value, bytes(bgra), len(bgra))
    and_stride = ((w + 15) // 16) * 2
    mask_buf = bytes(and_stride * h)
    hbm_mask = gdi32.CreateBitmap(w, h, 1, 1, mask_buf)
    if not hbm_mask:
        gdi32.DeleteObject(hbm_color)
        return 0
    ii = _ICONINFO(0, int(hotspot_x), int(hotspot_y), hbm_mask, hbm_color)
    hcur = user32.CreateIconIndirect(ctypes.byref(ii))
    gdi32.DeleteObject(hbm_color)
    gdi32.DeleteObject(hbm_mask)
    return int(hcur or 0)


def _render_hcursor_to_rgba(hcur, size: int) -> tuple[Image.Image | None, tuple[int, int]]:
    """Draw a Win32 HCURSOR into a straight-RGBA Pillow image and return its hotspot."""
    u = ctypes.windll.user32
    g = ctypes.windll.gdi32
    VP = ctypes.c_void_p
    u.DrawIconEx.argtypes = [VP, ctypes.c_int, ctypes.c_int, VP, ctypes.c_int, ctypes.c_int, ctypes.c_uint, VP, ctypes.c_ulong]
    u.GetIconInfo.argtypes = [VP, VP]
    u.GetIconInfo.restype = ctypes.c_int
    u.GetDC.argtypes = [VP]
    u.GetDC.restype = VP
    u.ReleaseDC.argtypes = [VP, VP]
    g.CreateCompatibleDC.argtypes = [VP]
    g.CreateCompatibleDC.restype = VP
    g.CreateDIBSection.argtypes = [VP, VP, ctypes.c_uint, VP, VP, ctypes.c_ulong]
    g.CreateDIBSection.restype = VP
    g.SelectObject.argtypes = [VP, VP]
    g.SelectObject.restype = VP
    g.DeleteObject.argtypes = [VP]
    g.DeleteDC.argtypes = [VP]

    class _ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", ctypes.c_int), ("xHotspot", ctypes.c_ulong), ("yHotspot", ctypes.c_ulong),
            ("hbmMask", VP), ("hbmColor", VP),
        ]

    class _BMI(ctypes.Structure):
        _fields_ = [
            ("biSize", ctypes.c_ulong), ("biWidth", ctypes.c_long), ("biHeight", ctypes.c_long),
            ("biPlanes", ctypes.c_ushort), ("biBitCount", ctypes.c_ushort),
            ("biCompression", ctypes.c_ulong), ("biSizeImage", ctypes.c_ulong),
            ("biXPelsPerMeter", ctypes.c_long), ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", ctypes.c_ulong), ("biClrImportant", ctypes.c_ulong),
        ]

    ii = _ICONINFO()
    hot = (0, 0)
    if u.GetIconInfo(hcur, ctypes.byref(ii)):
        hot = (int(ii.xHotspot), int(ii.yHotspot))
        if ii.hbmMask:
            g.DeleteObject(ii.hbmMask)
        if ii.hbmColor:
            g.DeleteObject(ii.hbmColor)

    sdc = u.GetDC(None)
    mdc = g.CreateCompatibleDC(sdc)
    bmi = _BMI(ctypes.sizeof(_BMI), size, -size, 1, 32, 0, size * size * 4, 0, 0, 0, 0)
    bits = VP()
    bmp = g.CreateDIBSection(sdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
    if not bmp or not bits.value:
        g.DeleteDC(mdc)
        u.ReleaseDC(None, sdc)
        return None, hot
    old = g.SelectObject(mdc, bmp)
    ctypes.memset(bits.value, 0, size * size * 4)
    u.DrawIconEx(mdc, 0, 0, hcur, size, size, 0, None, 3)
    buf = ctypes.string_at(bits.value, size * size * 4)
    g.SelectObject(mdc, old)
    g.DeleteObject(bmp)
    g.DeleteDC(mdc)
    u.ReleaseDC(None, sdc)
    im = Image.frombytes("RGBA", (size, size), buf, "raw", "BGRA")
    return (im if im.getbbox() else None), hot


def _capture_system_normal_arrow(size: int) -> Image.Image | None:
    """Snapshot the user's actual Windows OCR_NORMAL cursor (matches custom macOS packs too)."""
    if os.name != "nt":
        return None
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p
        u.LoadCursorW.argtypes = [VP, VP]
        u.LoadCursorW.restype = VP
        hc = u.LoadCursorW(None, VP(_OCR_NORMAL))
        if not hc:
            return None
        im, _ = _render_hcursor_to_rgba(hc, size)
        return im
    except Exception:
        return None


def _get_registry_arrow_path() -> tuple[str, str]:
    """Return (resolved_path, signature) for HKCU\\Control Panel\\Cursors\\Arrow if valid."""
    if os.name != "nt":
        return "", ""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors") as key:
            raw, _ = winreg.QueryValueEx(key, "Arrow")
        resolved = os.path.expandvars(str(raw or "").strip())
        if resolved and os.path.isfile(resolved):
            st = os.stat(resolved)
            return resolved, f"{resolved.lower()}:{st.st_mtime_ns}:{st.st_size}"
    except Exception:
        pass
    return "", ""


def _load_real_system_cursor(size: int, hi_scale: int = 3) -> tuple[Image.Image | None, Image.Image | None, tuple[int, int], str]:
    """Load the user's TRUE unmodified default arrow cursor at 1x and native hi-res + hotspot.

    Reading HKCU\\Control Panel\\Cursors\\Arrow directly ensures we never accidentally snapshot
    our own 04 comet even after an unclean restart, AND lets us pull the crisp native 96x96
    vector-grade cursor frame embedded inside MacOS Pack / Windows aero_arrow .cur files!
    """
    if os.name != "nt":
        return None, None, (0, 0), "non-nt"
    arrow_path, sig = _get_registry_arrow_path()
    hi_sz = size * hi_scale
    if arrow_path:
        try:
            u = ctypes.windll.user32
            VP = ctypes.c_void_p
            u.LoadImageW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
            u.LoadImageW.restype = VP
            u.DestroyCursor.argtypes = [VP]
            h_lo = u.LoadImageW(None, arrow_path, _IMAGE_CURSOR, size, size, _LR_LOADFROMFILE)
            im_lo, hot_lo = (None, (0, 0))
            if h_lo:
                im_lo, hot_lo = _render_hcursor_to_rgba(h_lo, size)
                u.DestroyCursor(h_lo)
            im_hi = None
            h_hi = u.LoadImageW(None, arrow_path, _IMAGE_CURSOR, hi_sz, hi_sz, _LR_LOADFROMFILE)
            if h_hi:
                im_hi, _ = _render_hcursor_to_rgba(h_hi, hi_sz)
                u.DestroyCursor(h_hi)
            if im_lo is not None:
                if im_hi is None:
                    im_hi = im_lo.resize((hi_sz, hi_sz), Image.Resampling.LANCZOS)
                return im_lo, im_hi, hot_lo, sig
        except Exception:
            pass
    # Fallback: live OCR_NORMAL (caller ensures _custom_active is False)
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p
        u.LoadCursorW.argtypes = [VP, VP]
        u.LoadCursorW.restype = VP
        hc = u.LoadCursorW(None, VP(_OCR_NORMAL))
        if hc:
            im_lo, hot_lo = _render_hcursor_to_rgba(hc, size)
            if im_lo is not None:
                return im_lo, im_lo.resize((hi_sz, hi_sz), Image.Resampling.LANCZOS), hot_lo, "ocr_normal"
    except Exception:
        pass
    return None, None, (0, 0), "fallback"


def _compute_edt(inside: list[bool], w: int, h: int) -> list[float]:
    """Fast pure-Python 1D-separable exact Euclidean distance transform (Meijster/Felzenszwalb)."""
    INF = 1e12
    # Pass 1: vertical squared distance to nearest False cell
    g = [INF] * (w * h)
    for x in range(w):
        best = INF
        for y in range(h):
            idx = y * w + x
            if not inside[idx]:
                best = 0.0
            elif best < INF:
                best += 1.0
            g[idx] = best * best if best < INF else INF
        best = INF
        for y in range(h - 1, -1, -1):
            idx = y * w + x
            if not inside[idx]:
                best = 0.0
            elif best < INF:
                best += 1.0
            v = best * best if best < INF else INF
            if v < g[idx]:
                g[idx] = v

    # Pass 2: horizontal lower envelope of parabolas -> exact squared Euclidean distance
    out = [0.0] * (w * h)
    v_idx = [0] * max(w, h)
    z = [0.0] * (max(w, h) + 1)
    for y in range(h):
        row = y * w
        k = 0
        v_idx[0] = 0
        z[0] = -INF
        z[1] = INF
        for q in range(1, w):
            fq = g[row + q]
            if fq >= INF:
                continue
            while True:
                p = v_idx[k]
                fp = g[row + p]
                if fp >= INF:
                    s = -INF
                else:
                    s = ((fq + q * q) - (fp + p * p)) / (2.0 * (q - p))
                if s <= z[k] and k > 0:
                    k -= 1
                else:
                    if s <= z[k]:
                        v_idx[k] = q
                    else:
                        k += 1
                        v_idx[k] = q
                        z[k] = s
                        z[k + 1] = INF
                    break
        k = 0
        for q in range(w):
            while z[k + 1] < q:
                k += 1
            p = v_idx[k]
            d2 = (q - p) * (q - p) + g[row + p]
            out[row + q] = math.sqrt(d2) if d2 < INF else float(w + h)
    return out


def _signed_distance_field(mask_img: Image.Image) -> list[float]:
    """Exact signed distance: negative inside shape, positive outside, 0 on exact contour."""
    w, h = mask_img.size
    px = mask_img.tobytes()
    fg = [b >= 112 for b in px]
    bg = [not v for v in fg]
    dist_out = _compute_edt(bg, w, h)
    dist_in = _compute_edt(fg, w, h)
    return [dist_out[i] - dist_in[i] for i in range(w * h)]


def _align_to_hotspot(img: Image.Image, src_hot: tuple[float, float], dst_hot: tuple[float, float]) -> Image.Image:
    """Shift RGBA canvas cleanly so src_hot lands pixel-exactly on dst_hot (zero tip jump!)."""
    dx = int(round(dst_hot[0] - src_hot[0]))
    dy = int(round(dst_hot[1] - src_hot[1]))
    if dx == 0 and dy == 0:
        return img.copy()
    w, h = img.size
    out = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    # Crop/paste manually so negative shifts are handled cleanly without clipping surprises
    sx0 = max(0, -dx)
    sy0 = max(0, -dy)
    sx1 = min(w, w - dx)
    sy1 = min(h, h - dy)
    if sx1 > sx0 and sy1 > sy0:
        crop = img.crop((sx0, sy0, sx1, sy1))
        out.paste(crop, (sx0 + dx, sy0 + dy))
    return out


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    if edge1 <= edge0:
        return 1.0 if x >= edge1 else 0.0
    t = max(0.0, min(1.0, (x - edge0) / (edge1 - edge0)))
    return t * t * (3.0 - 2.0 * t)


def _quintic_inout(t: float) -> float:
    x = max(0.0, min(1.0, t))
    return x * x * x * (x * (x * 6.0 - 15.0) + 10.0)


def _quintic_out(t: float) -> float:
    x = 1.0 - max(0.0, min(1.0, t))
    return 1.0 - x * x * x * x * x


_SDF_CACHE: dict[tuple, tuple[list[float], list[float], Image.Image, Image.Image, list[float], int]] = {}


def _prepare_morph_bundle(
    stock_img: Image.Image,
    active_img: Image.Image,
    src_hot: tuple[int, int] = (2, 1),
    dst_hot: tuple[int, int] = (2, 1),
    ss: int = 3,
    target_state: str = CURSOR_IDLE_NET,
) -> tuple[list[float], list[float], Image.Image, Image.Image, list[float], int]:
    """Precompute & cache hotspot-aligned hi-res images + exact SDF pair."""
    size = active_img.size[0]
    sw = size * ss
    # Key on pixel digest so different cursor packs or state frames stay uniquely cached
    s_bytes = stock_img.convert("RGBA").tobytes()
    key = (size, ss, src_hot, dst_hot, target_state, hash(s_bytes[:2048]) ^ hash(s_bytes[-2048:]))
    cached = _SDF_CACHE.get(key)
    if cached is not None:
        return cached

    a_rgba = stock_img.convert("RGBA")
    if a_rgba.size != (sw, sw):
        a_hi = a_rgba.resize((sw, sw), Image.Resampling.LANCZOS)
        a_src_hot = (src_hot[0] * ss, src_hot[1] * ss)
    else:
        a_hi = a_rgba
        a_src_hot = (src_hot[0] * ss, src_hot[1] * ss)
    dst_hot_ss = (dst_hot[0] * ss, dst_hot[1] * ss)
    a_aligned = _align_to_hotspot(a_hi, a_src_hot, dst_hot_ss)

    # Render crisp hi-res comet body mask + clean target frame at exact sw x sw!
    pts_hi = _comet_points(sw)
    b_mask = Image.new("L", (sw, sw), 0)
    ImageDraw.Draw(b_mask).polygon(pts_hi, fill=255)
    b_hi = render_cursor_frame(target_state, 0, size=sw) if target_state != CURSOR_OFFLINE else active_img.convert("RGBA").resize((sw, sw), Image.Resampling.LANCZOS)
    if b_hi.size != (sw, sw):
        b_hi = b_hi.resize((sw, sw), Image.Resampling.LANCZOS)

    # Extract SDF on compact half-res grid? No — exact 1.5x or full 96x96 takes ~25ms once & caches forever!
    a_mask = a_aligned.getchannel("A")
    sdf_a = _signed_distance_field(a_mask)
    sdf_b = _signed_distance_field(b_mask)

    # Precompute distance-from-tip map for liquid iridescent wave sweeping from the pinned apex
    hx, hy = float(dst_hot_ss[0]), float(dst_hot_ss[1])
    tip_d: list[float] = [0.0] * (sw * sw)
    max_d = max(1.0, math.hypot(sw * 0.62, sw * 0.72))
    for y in range(sw):
        dy = y - hy
        row = y * sw
        for x in range(sw):
            tip_d[row + x] = math.hypot(x - hx, dy) / max_d

    if len(_SDF_CACHE) > 24:
        _SDF_CACHE.clear()
    bundle = (sdf_a, sdf_b, a_aligned, b_hi, tip_d, sw)
    _SDF_CACHE[key] = bundle
    return bundle


def _transform_around_hotspot(
    img: Image.Image,
    scale: float,
    angle_deg: float = 0.0,
    dx: float = 0.0,
    dy: float = 0.0,
    hx: float = 2.0,
    hy: float = 1.0,
) -> Image.Image:
    """Scale, tilt, and nudge a cursor RGBA canvas smoothly around its hotspot tip."""
    w, h = img.size
    if abs(scale - 1.0) < 0.004 and abs(angle_deg) < 0.1 and abs(dx) < 0.1 and abs(dy) < 0.1:
        return img.copy()
    nw = max(4, int(round(w * scale)))
    nh = max(4, int(round(h * scale)))
    cur = img.resize((nw, nh), Image.Resampling.LANCZOS)
    if abs(angle_deg) >= 0.1:
        # Rotate around the scaled hotspot using exact affine-friendly padding
        pad = w
        big = Image.new("RGBA", (w + pad * 2, h + pad * 2), (0, 0, 0, 0))
        bx = pad + int(round(hx - hx * scale))
        by = pad + int(round(hy - hy * scale))
        big.alpha_composite(cur, (bx, by))
        center = (pad + hx, pad + hy)
        rot = big.rotate(angle_deg, resample=Image.Resampling.BICUBIC, center=center, expand=False)
        left = max(0, min(rot.width - w, int(round(pad - dx))))
        top = max(0, min(rot.height - h, int(round(pad - dy))))
        return rot.crop((left, top, left + w, top + h))
    canvas = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    px = int(round(hx - hx * scale + dx))
    py = int(round(hy - hy * scale + dy))
    canvas.alpha_composite(cur, (px, py))
    return canvas


def _scale_around_hotspot(img: Image.Image, scale: float, hx: int = 2, hy: int = 1) -> Image.Image:
    return _transform_around_hotspot(img, scale=scale, hx=float(hx), hy=float(hy))


def _apply_opacity(img: Image.Image, opacity: float) -> Image.Image:
    op = max(0.0, min(1.0, opacity))
    if op >= 0.995:
        return img
    out = img.copy()
    a = out.getchannel("A").point(lambda v: int(v * op))
    out.putalpha(a)
    return out


def _radial_wipe_mask(size: int, radius_frac: float, hx: int = 2, hy: int = 1, feather: float = 0.16) -> Image.Image:
    """Soft expanding radial wipe centered on the cursor tip (2, 1)."""
    max_r = math.hypot(size - hx, size - hy)
    r_outer = max_r * max(0.01, radius_frac + feather)
    ss = 2
    sw = size * ss
    mask = Image.new("L", (sw, sw), 0)
    d = ImageDraw.Draw(mask)
    cx, cy = hx * ss, hy * ss
    ro = r_outer * ss
    d.ellipse((cx - ro, cy - ro, cx + ro, cy + ro), fill=255)
    return mask.filter(ImageFilter.GaussianBlur(radius=max(1.0, feather * max_r * 0.28 * ss))).resize((size, size), Image.Resampling.LANCZOS)


def _ease_out_back(t: float) -> float:
    c1 = 1.70158
    c3 = c1 + 1.0
    x = max(0.0, min(1.0, t)) - 1.0
    return 1.0 + c3 * x * x * x + c1 * x * x


def render_activation_morph(
    stock_img: Image.Image,
    active_img: Image.Image,
    steps: int = 16,
    reverse: bool = False,
    pal: tuple[tuple[int, int, int], ...] | None = None,
    src_hot: tuple[int, int] = (2, 1),
    dst_hot: tuple[int, int] = (2, 1),
    target_state: str = CURSOR_IDLE_NET,
) -> list[Image.Image]:
    """True Euclidean SDF liquid metamorphosis between ANY default cursor and 04 comet.

    - Zero double-vision: ONE single continuous solid silhouette interpolates directly via
      signed distance fields `SDF(t) = (1 - m)*SDF_stock + m*SDF_comet`.
    - Zero tip jump: Both shapes are pinned pixel-exactly onto `dst_hot` (2, 1).
    - Tail retraction: White Windows arrow tails literally retract smoothly into the heel.
    - Bespoke enter & exit curves: Enter ignites crisply at the tip and sweeps iridescent
      energy smoothly down the contour into frame 0 of `target_state`; exit serenely draws
      the energy back to the tip and settles identically onto the user's real default cursor!
    """
    ss = 3
    size = active_img.size[0]
    palette = pal or _MOOD_PALETTES.get(target_state, _MOOD_PALETTES[CURSOR_IDLE_NET])
    sdf_a, sdf_b, a_aligned, b_hi, tip_d, sw = _prepare_morph_bundle(
        stock_img, active_img, src_hot=src_hot, dst_hot=dst_hot, ss=ss, target_state=target_state,
    )
    a_px = a_aligned.tobytes()
    b_px = b_hi.tobytes()

    # Core interior palette matching each active state so color flows seamlessly inside the shape!
    if target_state == CURSOR_DANGER:
        core_rgb = (36, 10, 16)
    elif target_state == CURSOR_SCANNING:
        core_rgb = (10, 16, 26)
    elif target_state == CURSOR_HEALING:
        core_rgb = (9, 25, 20)
    elif target_state == CURSOR_LOCKDOWN:
        core_rgb = (15, 16, 21)
    else:
        core_rgb = (13, 13, 16)

    # Detect stock interior polarity via MEDIAN luminance of opaque pixels so a thick white
    # border around a small black macOS cursor never tricks us into classifying it as white!
    lums: list[int] = []
    for idx in range(0, sw * sw, 3):
        pi = idx * 4
        if a_px[pi + 3] > 200:
            lums.append((a_px[pi] * 299 + a_px[pi + 1] * 587 + a_px[pi + 2] * 114) // 1000)
    lums.sort()
    stock_is_dark = bool(lums and lums[len(lums) // 2] < 120)
    base_rim_stock = (255, 255, 255) if stock_is_dark else (28, 30, 36)

    pts_hi = _comet_points(sw)
    rim_live = 0.92 * ss
    c0, c1, c2 = palette[0], palette[1], palette[2]
    frames: list[Image.Image] = []
    hx_ss, hy_ss = dst_hot[0] * ss, dst_hot[1] * ss

    # Pure solid stock fill so the old baked border NEVER floats inside the expanding silhouette!
    a_fill_rgb = (8, 8, 10) if stock_is_dark else (246, 248, 252)

    for i in range(1, steps + 1):
        raw_u = i / (steps + 1)
        # Enter: hold contour briefly while native border hands off to live liquid rim,
        # then smoothly glide outward into 04 comet with zero inner seam!
        if not reverse:
            u = raw_u
            m = _quintic_out(max(0.0, min(1.0, (u - 0.06) / 0.80)))
            fill_mix = _smoothstep(0.10, 0.72, u)
            end_snap = _smoothstep(0.66, 1.0, u)
            start_snap = 1.0 - _smoothstep(0.0, 0.14, u)
            sweep_head = -0.02 + _quintic_out(u) * 1.24
            energy_env = math.sin(min(1.0, u / 0.96) * math.pi)
            sh_alpha = _smoothstep(0.22, 0.88, u) * 0.36
            breath = 1.0 + 0.022 * math.sin(_smoothstep(0.0, 0.86, u) * math.pi)
        else:
            u = 1.0 - raw_u
            m = _quintic_inout(max(0.0, min(1.0, (u - 0.04) / 0.92)))
            fill_mix = _smoothstep(0.14, 0.76, u)
            end_snap = _smoothstep(0.76, 1.0, u)
            start_snap = 1.0 - _smoothstep(0.0, 0.18, u)
            sweep_head = -0.02 + u * 1.18
            energy_env = math.sin(min(1.0, u) * math.pi) * 0.88
            sh_alpha = _smoothstep(0.16, 0.82, u) * 0.34
            breath = 1.0 + 0.012 * math.sin(u * math.pi)

        buf = bytearray(sw * sw * 4)
        mask_bytes = bytearray(sw * sw)
        inv_m = 1.0 - m
        inv_fill = 1.0 - fill_mix
        inv_start = 1.0 - start_snap
        inv_end = 1.0 - end_snap
        aa_rim = 1.10 * ss * 0.45
        rim_cutoff = rim_live * 1.28

        # Pure solid interior color transition (stock solid fill -> matte carbon/tint core)
        base_r = a_fill_rgb[0] * inv_fill + core_rgb[0] * fill_mix
        base_g = a_fill_rgb[1] * inv_fill + core_rgb[1] * fill_mix
        base_b = a_fill_rgb[2] * inv_fill + core_rgb[2] * fill_mix
        hair_r = base_rim_stock[0] * inv_fill + 206.0 * fill_mix
        hair_g = base_rim_stock[1] * inv_fill + 214.0 * fill_mix
        hair_b = base_rim_stock[2] * inv_fill + 228.0 * fill_mix

        for idx in range(sw * sw):
            d = sdf_a[idx] * inv_m + sdf_b[idx] * m
            if d > aa_rim + 1.4:
                continue
            cov = 1.0 if d <= -aa_rim else max(0.0, min(1.0, (aa_rim - d) / (2.0 * aa_rim)))
            mask_bytes[idx] = int(round(cov * 255.0))
            pi = idx * 4

            br, bg, bb = base_r, base_g, base_b

            # Razor-sharp liquid rim strictly glued to the LIVE morphed contour (d ~= 0)!
            if -rim_cutoff <= d <= rim_live * 0.78:
                rim_pos = 1.0 - abs(d + 0.18 * ss) / (rim_live * 1.18)
                on_rim = max(0.0, min(1.0, rim_pos))
                if on_rim > 0.02:
                    td = tip_d[idx]
                    t_pal = td % 1.0
                    if t_pal < 0.5:
                        f = t_pal * 2.0
                        pr = c0[0] + (c1[0] - c0[0]) * f
                        pg = c0[1] + (c1[1] - c0[1]) * f
                        pb = c0[2] + (c1[2] - c0[2]) * f
                    else:
                        f = (t_pal - 0.5) * 2.0
                        pr = c1[0] + (c2[0] - c1[0]) * f
                        pg = c1[1] + (c2[1] - c1[1]) * f
                        pb = c1[2] + (c2[2] - c1[2]) * f

                    hr, hg, hb = hair_r, hair_g, hair_b

                    # Luminous iridescent wave sweeping smoothly from the pinned tip down BOTH edges!
                    if energy_env > 0.02:
                        dist_head = abs(td - sweep_head)
                        crest = math.exp(-dist_head * dist_head / 0.055)
                        trail = max(0.0, 0.72 - 0.55 * max(0.0, sweep_head - td)) if td <= sweep_head else 0.0
                        wave_band = max(crest, trail) * energy_env
                        if wave_band > 0.01:
                            wmix = min(1.0, wave_band * 1.25)
                            spec = max(0.0, (wave_band - 0.48) / 0.52) * 0.72
                            rr = pr + (255.0 - pr) * spec
                            rg = pg + (255.0 - pg) * spec
                            rb = pb + (255.0 - pb) * spec
                            hr = hr * (1.0 - wmix) + rr * wmix
                            hg = hg * (1.0 - wmix) + rg * wmix
                            hb = hb * (1.0 - wmix) + rb * wmix

                    rk = min(1.0, (on_rim ** 0.72) * 0.96)
                    br = br * (1.0 - rk) + hr * rk
                    bg = bg * (1.0 - rk) + hg * rk
                    bb = bb * (1.0 - rk) + hb * rk

            out_r, out_g, out_b, out_a = br, bg, bb, cov * 255.0

            # Seamless pixel-exact handoff at start (stock arrow) & end (frame 0 of live comet)
            if start_snap > 0.01:
                out_r = out_r * inv_start + a_px[pi] * start_snap
                out_g = out_g * inv_start + a_px[pi + 1] * start_snap
                out_b = out_b * inv_start + a_px[pi + 2] * start_snap
                out_a = out_a * inv_start + a_px[pi + 3] * start_snap
            if end_snap > 0.01:
                out_r = out_r * inv_end + b_px[pi] * end_snap
                out_g = out_g * inv_end + b_px[pi + 1] * end_snap
                out_b = out_b * inv_end + b_px[pi + 2] * end_snap
                out_a = out_a * inv_end + b_px[pi + 3] * end_snap

            buf[pi] = max(0, min(255, int(round(out_r))))
            buf[pi + 1] = max(0, min(255, int(round(out_g))))
            buf[pi + 2] = max(0, min(255, int(round(out_b))))
            buf[pi + 3] = max(0, min(255, int(round(out_a))))

        shape = Image.frombytes("RGBA", (sw, sw), bytes(buf))

        # Tiny subtle optical drop shadow grows smoothly beneath the active comet
        canvas = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
        if sh_alpha > 0.02:
            sh_mask = Image.frombytes("L", (sw, sw), bytes(mask_bytes))
            sh_blur = sh_mask.filter(ImageFilter.GaussianBlur(radius=1.1 * ss)).point(lambda p: int(p * sh_alpha))
            sh_img = Image.new("RGBA", (sw, sw), (0, 0, 0, 255))
            sh_img.putalpha(sh_blur)
            canvas.alpha_composite(sh_img, (int(0.25 * ss), int(0.65 * ss)))
        canvas = Image.alpha_composite(canvas, shape)

        # Gentle living scale breath pinned strictly to the exact hotspot (no rotation ghosting!)
        if abs(breath - 1.0) > 0.003:
            canvas = _transform_around_hotspot(canvas, breath, hx=hx_ss, hy=hy_ss)

        # Crisp micro-glint spark right at the pinned tip during ignition (tasteful, never loud!)
        glint_env = math.sin(min(1.0, u / 0.55) * math.pi) if (not reverse and u < 0.55) else 0.0
        if glint_env > 0.08:
            gl = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
            gd = ImageDraw.Draw(gl)
            tx, ty = pts_hi[0] if m > 0.55 else (hx_ss, hy_ss)
            gr = max(2, int(round(ss * (0.45 + 0.65 * glint_env))))
            gd.ellipse((tx - gr - 1, ty - gr - 1, tx + gr + 1, ty + gr + 1), fill=(*c0, int(115 * glint_env)))
            gd.ellipse((tx - gr + 1, ty - gr + 1, tx + gr - 1, ty + gr - 1), fill=(255, 255, 255, int(230 * glint_env)))
            canvas = Image.alpha_composite(canvas, gl)

        frames.append(canvas.resize((size, size), Image.Resampling.LANCZOS))
    return frames


def render_morph_sequence(
    from_img: Image.Image,
    to_img: Image.Image,
    steps: int = 10,
    pal: tuple[tuple[int, int, int], ...] | None = None,
) -> list[Image.Image]:
    """Fluid 2x-SS kinetic pulse morph between active cursor states (tilt + pop + energy ring)."""
    ss = 2
    a_base = from_img.convert("RGBA")
    b_base = to_img.convert("RGBA")
    size = b_base.size[0]
    sw = size * ss
    a_hi = a_base.resize((sw, sw), Image.Resampling.LANCZOS)
    b_hi = b_base.resize((sw, sw), Image.Resampling.LANCZOS)
    palette = pal or _MOOD_PALETTES[CURSOR_SCANNING]
    seq: list[Image.Image] = []
    hx_ss, hy_ss = 2.0 * ss, 1.0 * ss

    for i in range(1, steps + 1):
        u = i / (steps + 1)
        eased = u * u * (3.0 - 2.0 * u)
        env = math.sin(u * math.pi)
        pop = 1.0 + 0.10 * env
        tilt = -4.5 * env * math.cos(u * math.pi)
        blended = Image.blend(a_hi, b_hi, eased)
        frame = _transform_around_hotspot(blended, pop, angle_deg=tilt, hx=hx_ss, hy=hy_ss)
        # Subtle expanding transition ring
        rr = (0.14 + 0.56 * u) * sw
        rl = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
        ImageDraw.Draw(rl).ellipse((hx_ss - rr, hy_ss - rr, hx_ss + rr, hy_ss + rr), outline=(*palette[0], int(105 * env)), width=max(2, ss))
        frame = Image.alpha_composite(frame, rl)
        seq.append(frame.resize((size, size), Image.Resampling.LANCZOS))
    return seq


def ensure_cursor_files(
    size: int | None = None,
    style: str = "comet",
    fps: int = 30,
    base_dir: Path = CURSORS_DIR,
) -> dict[str, list[Path]]:
    del style
    fps_tier = int(fps) if int(fps) in VALID_CURSOR_FPS else 30
    base_sz = size or get_user_cursor_size()
    folder = base_dir / f"comet_v2_px{base_sz}_{fps_tier}fps"
    folder.mkdir(parents=True, exist_ok=True)
    result: dict[str, list[Path]] = {}
    counts = _FPS_FRAME_MAP[fps_tier]

    for state_key, count in counts.items():
        paths: list[Path] = []
        for idx in range(count):
            cur_path = folder / f"{state_key.lower()}_{idx:02d}.cur"
            if not cur_path.exists():
                frame = render_cursor_frame(state_key, idx, size=base_sz, total_frames=count)
                cur_path.write_bytes(encode_cur_bytes([frame], hotspot_x=2, hotspot_y=1))
            paths.append(cur_path)
        result[state_key] = paths
    return result


def _load_registry_slot_cursor(reg_name: str, size: int, hi_scale: int = 3) -> tuple[Image.Image | None, Image.Image | None, tuple[int, int], str]:
    """Load ANY cursor slot from HKCU\\Control Panel\\Cursors at 1x and native hi-res + hotspot."""
    if os.name != "nt":
        return None, None, (0, 0), "non-nt"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Cursors") as key:
            raw, _ = winreg.QueryValueEx(key, reg_name)
        resolved = os.path.expandvars(str(raw or "").strip())
        if not resolved or not os.path.isfile(resolved):
            return None, None, (0, 0), ""
        st = os.stat(resolved)
        sig = f"{resolved.lower()}:{st.st_mtime_ns}:{st.st_size}"
    except Exception:
        return None, None, (0, 0), ""
    hi_sz = size * hi_scale
    try:
        u = ctypes.windll.user32
        VP = ctypes.c_void_p
        u.LoadImageW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u.LoadImageW.restype = VP
        u.DestroyCursor.argtypes = [VP]
        h_lo = u.LoadImageW(None, resolved, _IMAGE_CURSOR, size, size, _LR_LOADFROMFILE)
        im_lo, hot_lo = (None, (0, 0))
        if h_lo:
            im_lo, hot_lo = _render_hcursor_to_rgba(h_lo, size)
            u.DestroyCursor(h_lo)
        im_hi = None
        h_hi = u.LoadImageW(None, resolved, _IMAGE_CURSOR, hi_sz, hi_sz, _LR_LOADFROMFILE)
        if h_hi:
            im_hi, _ = _render_hcursor_to_rgba(h_hi, hi_sz)
            u.DestroyCursor(h_hi)
        if im_lo is not None:
            if im_hi is None:
                im_hi = im_lo.resize((hi_sz, hi_sz), Image.Resampling.LANCZOS)
            return im_lo, im_hi, hot_lo, sig
    except Exception:
        pass
    return None, None, (0, 0), ""


def render_styled_cursor_frames(
    hi_img: Image.Image,
    size: int,
    state_key: str,
    total_frames: int = 16,
    motion: str = "radial",
) -> list[Image.Image]:
    """Re-skin ANY real cursor silhouette (Hand, IBeam, Resize, Wait...) into 04 comet design.

    Preserves the exact authentic MacOS-Pack / Windows shape AND preserves high-saturation
    semantic badges (e.g. red not-allowed slash or spinner tint) inside the obsidian body!
    Uses a sparse active-pixel table so rendering a full animation loop takes ~10-20ms in RAM.
    """
    ss = 3
    sw = size * ss
    src = hi_img.convert("RGBA")
    if src.size != (sw, sw):
        src = src.resize((sw, sw), Image.Resampling.LANCZOS)
    px = src.tobytes()
    mask = src.getchannel("A")
    sdf = _signed_distance_field(mask)

    # Bounding box & centroid of the real cursor silhouette
    min_x, min_y, max_x, max_y = sw, sw, 0, 0
    sx_sum, sy_sum, cnt = 0.0, 0.0, 0
    for y in range(sw):
        row = y * sw
        for x in range(sw):
            if sdf[row + x] <= 0.0:
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y
                sx_sum += x
                sy_sum += y
                cnt += 1
    if cnt == 0:
        empty = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        return [empty.copy() for _ in range(max(1, total_frames))]
    cx = sx_sum / cnt
    cy = sy_sum / cnt
    span_x = max(1.0, float(max_x - min_x))
    span_y = max(1.0, float(max_y - min_y))

    # Build sparse table of only visible pixels: (pi, cov_u8, on_rim, wave_u, accent_tuple_or_None)
    aa_rim = 1.05 * ss * 0.45
    rim_w = 0.98 * ss
    rim_cut = rim_w * 1.32
    sparse: list[tuple[int, int, float, float, tuple[int, int, int] | None]] = []
    mask_bytes = bytearray(sw * sw)
    for idx in range(sw * sw):
        d = sdf[idx]
        if d > aa_rim + 1.0:
            continue
        cov = 1.0 if d <= -aa_rim else max(0.0, min(1.0, (aa_rim - d) / (2.0 * aa_rim)))
        cov_u8 = int(round(cov * 255.0))
        if cov_u8 <= 0:
            continue
        mask_bytes[idx] = cov_u8
        on_rim = 0.0
        if -rim_cut <= d <= rim_w * 0.72:
            on_rim = max(0.0, min(1.0, 1.0 - abs(d + 0.22 * ss) / (rim_w * 1.18)))
        y, x = divmod(idx, sw)
        if motion == "vertical":
            wu = (y - min_y) / span_y
        elif motion == "horizontal":
            wu = (x - min_x) / span_x
        else:
            wu = (math.atan2(y - cy, x - cx) / (2.0 * math.pi)) % 1.0

        pi = idx * 4
        r0, g0, b0, a0 = px[pi], px[pi + 1], px[pi + 2], px[pi + 3]
        # Preserve vivid semantic colors (red slash, blue spinner, yellow badges) subtly,
        # AND capture internal light/dark structure (e.g. SizeAll cross, Hand finger creases!)
        sat = max(r0, g0, b0) - min(r0, g0, b0)
        lum0 = (r0 * 299 + g0 * 587 + b0 * 114) // 1000
        if a0 > 180 and sat >= 58 and on_rim < 0.35 and d < -1.0 * ss:
            accent: tuple[int, int, int] | None = (r0, g0, b0)
            etch = 0.0
        else:
            accent = None
            # For dark-cross-in-white (SizeAll, Hand creases), etch dark interior pixels subtly lighter
            etch = ((255.0 - lum0) / 255.0) if (a0 > 180 and lum0 < 90 and d < -1.0 * ss) else 0.0
        sparse.append((pi, cov_u8, on_rim, wu, accent, etch))

    # Only enable etching if the cursor actually has BOTH bright interior (>160) & dark details (<90)
    # so solid black cursors (like UpArrow / IBeam) stay pure deep obsidian!
    hi_int = sum(1 for item in sparse if item[4] is None and (px[item[0]] * 299 + px[item[0] + 1] * 587 + px[item[0] + 2] * 114) // 1000 > 175)
    lo_int = sum(1 for item in sparse if item[5] > 0.35)
    use_etch = hi_int > 40 and lo_int > 25

    # Pre-bake subtle optical drop shadow ONCE for all frames
    sh_blur = Image.frombytes("L", (sw, sw), bytes(mask_bytes)).filter(
        ImageFilter.GaussianBlur(radius=1.0 * ss)
    ).point(lambda v: int(v * 0.34))
    shadow_base = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    sh_fill = Image.new("RGBA", (sw, sw), (0, 0, 0, 255))
    sh_fill.putalpha(sh_blur)
    shadow_base.alpha_composite(sh_fill, (int(0.22 * ss), int(0.58 * ss)))

    pal = _MOOD_PALETTES.get(state_key, _MOOD_PALETTES[CURSOR_IDLE_NET])
    c0, c1, c2 = pal[0], pal[1], pal[2]
    is_linear = motion in ("vertical", "horizontal")
    n_frames = max(1, int(total_frames))
    frames: list[Image.Image] = []

    for f_idx in range(n_frames):
        phase = f_idx / n_frames
        wave = 0.5 + 0.5 * math.sin(phase * 2.0 * math.pi)
        if state_key == CURSOR_DANGER:
            core = (int(28 + 20 * wave), 9, 14)
            base_rim = (244.0, 63.0, 94.0)
            base_rim_a = 0.72 + 0.24 * wave
            trail_span = 0.28
            twin = True
        elif state_key == CURSOR_SCANNING:
            core = (10, 16, 26)
            base_rim = (96.0, 198.0, 248.0)
            base_rim_a = 0.74
            trail_span = 0.30
            twin = True
        elif state_key == CURSOR_HEALING:
            core = (9, int(18 + 14 * wave), 18)
            base_rim = (52.0, 211.0, 153.0)
            base_rim_a = 0.76
            trail_span = 0.56
            twin = False
        elif state_key == CURSOR_LOCKDOWN:
            core = (15, 16, 21)
            base_rim = (224.0, 230.0, 240.0)
            base_rim_a = 0.74
            trail_span = 0.24
            twin = False
        else:
            core = (13, 13, 16)
            base_rim = (232.0, 236.0, 244.0)
            base_rim_a = 0.68
            trail_span = 0.32
            twin = False

        # Linear bounce for IBeam/SizeNS/SizeWE so light sweeps tip-to-tip naturally
        lin_pos = abs(2.0 * phase - 1.0) if is_linear else phase
        buf = bytearray(sw * sw * 4)

        for pi, cov_u8, on_rim, wu, accent, etch in sparse:
            if accent is not None:
                # Blend vivid badge colors nicely into obsidian glass so icons remain unmistakable
                br = core[0] * 0.22 + accent[0] * 0.78
                bg = core[1] * 0.22 + accent[1] * 0.78
                bb = core[2] * 0.22 + accent[2] * 0.78
            elif use_etch and etch > 0.05:
                # Subtle sculpted silver-glass crease / inner 4-way arrow cross inside obsidian body!
                ek = etch * 0.52
                br = core[0] + (225.0 - core[0]) * ek
                bg = core[1] + (232.0 - core[1]) * ek
                bb = core[2] + (242.0 - core[2]) * ek
            else:
                br, bg, bb = float(core[0]), float(core[1]), float(core[2])

            if on_rim > 0.02:
                if is_linear:
                    d_hit = abs(wu - lin_pos)
                    glow = max(0.0, 1.0 - d_hit / trail_span) ** 1.15
                    if twin:
                        d_hit2 = abs(wu - (1.0 - lin_pos))
                        glow = max(glow, max(0.0, 1.0 - d_hit2 / trail_span) ** 1.15)
                    pal_u = wu
                else:
                    # Smooth trailing comet arc behind the gliding bright bead
                    back = (phase - wu) % 1.0
                    glow = ((1.0 - back / trail_span) ** 1.15) if back < trail_span else 0.0
                    if twin:
                        back2 = ((phase + 0.5) - wu) % 1.0
                        if back2 < trail_span:
                            glow = max(glow, (1.0 - back2 / trail_span) ** 1.15)
                    pal_u = (wu - phase) % 1.0

                if pal_u < 0.5:
                    t_p = pal_u * 2.0
                    pr = c0[0] + (c1[0] - c0[0]) * t_p
                    pg = c0[1] + (c1[1] - c0[1]) * t_p
                    pb = c0[2] + (c1[2] - c0[2]) * t_p
                else:
                    t_p = (pal_u - 0.5) * 2.0
                    pr = c1[0] + (c2[0] - c1[0]) * t_p
                    pg = c1[1] + (c2[1] - c1[1]) * t_p
                    pb = c1[2] + (c2[2] - c1[2]) * t_p

                spec = max(0.0, (glow - 0.52) / 0.48) * 0.92
                gr = pr + (255.0 - pr) * spec
                gg = pg + (255.0 - pg) * spec
                gb = pb + (255.0 - pb) * spec

                hr = base_rim[0] * (1.0 - glow) + gr * glow
                hg = base_rim[1] * (1.0 - glow) + gg * glow
                hb = base_rim[2] * (1.0 - glow) + gb * glow
                rk = min(1.0, (on_rim ** 0.68) * max(base_rim_a, glow))
                br = br * (1.0 - rk) + hr * rk
                bg = bg * (1.0 - rk) + hg * rk
                bb = bb * (1.0 - rk) + hb * rk

            buf[pi] = max(0, min(255, int(round(br))))
            buf[pi + 1] = max(0, min(255, int(round(bg))))
            buf[pi + 2] = max(0, min(255, int(round(bb))))
            buf[pi + 3] = cov_u8

        out = shadow_base.copy()
        out.alpha_composite(Image.frombytes("RGBA", (sw, sw), bytes(buf)))
        frames.append(out.resize((size, size), Image.Resampling.LANCZOS))
    return frames


class CursorController:
    """Swaps OCR_NORMAL with distinct comet motions, smooth morphs, and 20/30/60 FPS pacing."""

    def __init__(self, is_enabled=None, get_style=None, get_fps=None, get_idle_s=None, get_all_types=None) -> None:
        self._is_enabled = is_enabled or (lambda: True)
        self._get_style = get_style or (lambda: "comet")
        self._get_fps = get_fps or (lambda: 30)
        self._get_idle_s = get_idle_s or (lambda: 0.0)
        self._get_all_types = get_all_types or (lambda: True)
        self._lock = threading.Lock()
        self._state = CURSOR_OFFLINE
        self._custom_active = False
        self._running = False
        self._thread: threading.Thread | None = None
        self._size = get_user_cursor_size()
        self._loaded_fps = 30
        self._handles: dict[str, list[int]] = {}
        # Secondary cursor slots (Hand, IBeam, Wait, Resize, Move, No, Help...) lazily built on first active event
        self._slot_sources: dict[int, tuple[str, str, Image.Image, tuple[int, int], str]] = {}
        self._slot_handles: dict[tuple[int, str], list[int]] = {}
        self._slot_sigs: dict[int, str] = {}
        self._last_slot_idx: dict[tuple[int, str], int] = {}
        self._rep_images: dict[str, Image.Image] = {}
        self._stock_hi: Image.Image | None = None
        self._stock_hot: tuple[int, int] = (2, 1)
        self._stock_sig: str = ""
        self._last_scheme_check = 0.0
        self._user32 = ctypes.windll.user32 if os.name == "nt" else None
        if self._user32:
            VP = ctypes.c_void_p
            self._user32.LoadImageW.argtypes = [VP, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
            self._user32.LoadImageW.restype = VP
            self._user32.CopyIcon.argtypes = [VP]
            self._user32.CopyIcon.restype = VP
            self._user32.SetSystemCursor.argtypes = [VP, ctypes.c_ulong]
            self._user32.SetSystemCursor.restype = ctypes.c_int
            self._user32.DestroyCursor.argtypes = [VP]
            self._user32.DestroyCursor.restype = ctypes.c_int
            self._user32.SystemParametersInfoW.argtypes = [ctypes.c_uint, ctypes.c_uint, VP, ctypes.c_uint]
            self._user32.SystemParametersInfoW.restype = ctypes.c_int

    @property
    def cursor_size(self) -> int:
        return self._size

    @property
    def current_state(self) -> str:
        with self._lock:
            return self._state

    def _refresh_stock_cursor(self, force: bool = False) -> None:
        """Load the user's true unmodified Windows/macOS cursor + exact hotspot (auto-tracks scheme changes)."""
        now = time.monotonic()
        if not force and (now - self._last_scheme_check) < 8.0 and CURSOR_OFFLINE in self._rep_images:
            return
        self._last_scheme_check = now
        _, cur_sig = _get_registry_arrow_path()
        if not force and cur_sig and cur_sig == self._stock_sig and CURSOR_OFFLINE in self._rep_images:
            return
        im_lo, im_hi, hot, sig = _load_real_system_cursor(self._size, hi_scale=3)
        if im_lo is not None:
            self._rep_images[CURSOR_OFFLINE] = im_lo
            self._stock_hi = im_hi
            self._stock_hot = hot
            self._stock_sig = sig
        elif CURSOR_OFFLINE not in self._rep_images:
            fb = render_cursor_frame(CURSOR_OFFLINE, 0, size=self._size)
            self._rep_images[CURSOR_OFFLINE] = fb
            self._stock_hi = fb.resize((self._size * 3, self._size * 3), Image.Resampling.LANCZOS)
            self._stock_hot = (2, 1)
            self._stock_sig = "fallback"

    def _load_handles_for_fps(self, fps: int) -> None:
        fps_tier = int(fps) if int(fps) in VALID_CURSOR_FPS else 30
        files = ensure_cursor_files(size=self._size, fps=fps_tier)
        new_handles: dict[str, list[int]] = {}
        self._refresh_stock_cursor(force=True)
        for state_key, paths in files.items():
            self._rep_images[state_key] = render_cursor_frame(state_key, 0, size=self._size, total_frames=len(paths))
            hlist: list[int] = []
            for p in paths:
                hcur = self._user32.LoadImageW(None, str(p), _IMAGE_CURSOR, self._size, self._size, _LR_LOADFROMFILE)
                if hcur:
                    hlist.append(int(hcur))
            if hlist:
                new_handles[state_key] = hlist
        old = self._handles
        self._handles = new_handles
        self._loaded_fps = fps_tier
        for hlist in old.values():
            for h in hlist:
                try:
                    self._user32.DestroyCursor(h)
                except Exception:
                    pass

    def start(self) -> bool:
        if os.name != "nt" or self._running:
            return self._running
        try:
            self._load_handles_for_fps(self._get_fps())
        except Exception:
            return False
        if not self._handles:
            return False
        self._running = True
        atexit.register(self.restore)
        self._thread = threading.Thread(target=self._loop, daemon=True, name="cursor-me-cursor")
        self._thread.start()
        return True

    def set_state(self, state_key: str) -> None:
        with self._lock:
            self._state = state_key if (state_key in _LOOP_DURATION_S or state_key == CURSOR_OFFLINE) else CURSOR_OFFLINE

    def _play_morph(self, from_state: str, to_state: str, fps_tier: int) -> None:
        if not self._user32:
            return
        self._refresh_stock_cursor(force=False)
        src = self._rep_images.get(from_state)
        dst = self._rep_images.get(to_state)
        if src is None or dst is None:
            return
        stock_hi_or_lo = self._stock_hi if self._stock_hi is not None else src
        if from_state == CURSOR_OFFLINE and to_state != CURSOR_OFFLINE:
            steps = 10 if fps_tier == 20 else 14 if fps_tier == 30 else 20
            total_s = 0.33
            seq = render_activation_morph(
                stock_hi_or_lo, dst, steps=steps, reverse=False,
                pal=_MOOD_PALETTES.get(to_state), src_hot=self._stock_hot, dst_hot=(2, 1),
                target_state=to_state,
            )
        elif from_state != CURSOR_OFFLINE and to_state == CURSOR_OFFLINE:
            steps = 8 if fps_tier == 20 else 12 if fps_tier == 30 else 18
            total_s = 0.28
            seq = render_activation_morph(
                stock_hi_or_lo, src, steps=steps, reverse=True,
                pal=_MOOD_PALETTES.get(from_state), src_hot=self._stock_hot, dst_hot=(2, 1),
                target_state=from_state,
            )
        else:
            steps = 7 if fps_tier == 20 else 10 if fps_tier == 30 else 14
            total_s = 0.22
            seq = render_morph_sequence(src, dst, steps=steps, pal=_MOOD_PALETTES.get(to_state))

        if not seq:
            return
        step_dt = total_s / len(seq)
        _set_timer_res(True)
        try:
            t0 = time.perf_counter()
            for i, mid_img in enumerate(seq):
                with self._lock:
                    if not self._running or self._state != to_state:
                        return
                    hcur = _create_ram_hcursor(self._user32, mid_img, self._size, hotspot_x=2, hotspot_y=1)
                    if hcur:
                        if self._user32.SetSystemCursor(hcur, _OCR_NORMAL):
                            self._custom_active = True
                        else:
                            self._user32.DestroyCursor(hcur)
                target = t0 + (i + 1) * step_dt
                rem = target - time.perf_counter()
                if rem > 0.001:
                    time.sleep(rem)
        finally:
            _set_timer_res(False)

    def _restore_stock_unlocked(self) -> None:
        if self._user32 and self._custom_active:
            try:
                self._user32.SystemParametersInfoW(_SPI_SETCURSORS, 0, None, 0)
            except Exception:
                pass
            self._custom_active = False

    def restore(self) -> None:
        with self._lock:
            self._state = CURSOR_OFFLINE
            self._restore_stock_unlocked()

    def _destroy_slot_handles(self) -> None:
        if not self._user32:
            self._slot_handles.clear()
            self._last_slot_idx.clear()
            return
        for hlist in self._slot_handles.values():
            for h in hlist:
                try:
                    self._user32.DestroyCursor(h)
                except Exception:
                    pass
        self._slot_handles.clear()
        self._last_slot_idx.clear()

    def _ensure_slot_sources(self) -> None:
        """Load real unmodified secondary system cursors (Hand, IBeam, Resize, Wait...)."""
        for reg_name, ocr_id, motion in _CURSOR_SLOTS:
            _, im_hi, hot_lo, sig = _load_registry_slot_cursor(reg_name, self._size, hi_scale=3)
            if im_hi is not None and sig:
                if self._slot_sigs.get(ocr_id) != sig:
                    # Scheme changed -> clear stale baked handles for this slot
                    stale_keys = [k for k in self._slot_handles if k[0] == ocr_id]
                    for k in stale_keys:
                        for h in self._slot_handles.pop(k, []):
                            try:
                                self._user32.DestroyCursor(h)
                            except Exception:
                                pass
                    self._slot_sigs[ocr_id] = sig
                self._slot_sources[ocr_id] = (reg_name, motion, im_hi, hot_lo, sig)

    def _get_or_bake_slot(self, ocr_id: int, state_key: str) -> list[int]:
        """Lazily bake & cache HCURSOR frames for a secondary slot + active mood."""
        key = (ocr_id, state_key)
        existing = self._slot_handles.get(key)
        if existing:
            return existing
        spec = self._slot_sources.get(ocr_id)
        if spec is None or not self._user32:
            return []
        _, motion, im_hi, hot_lo, _ = spec
        # Primary typing/link cursors get fuller FPS; utility resize/help slots stay super lean
        if ocr_id in _PRIMARY_SLOT_OCRS:
            n_frames = 14 if self._loaded_fps <= 20 else 20 if self._loaded_fps == 30 else 28
        else:
            n_frames = 8 if self._loaded_fps <= 20 else 12 if self._loaded_fps == 30 else 16
        pil_frames = render_styled_cursor_frames(im_hi, self._size, state_key, total_frames=n_frames, motion=motion)
        hlist: list[int] = []
        hx = max(0, min(self._size - 1, int(hot_lo[0])))
        hy = max(0, min(self._size - 1, int(hot_lo[1])))
        for im in pil_frames:
            hc = _create_ram_hcursor(self._user32, im, self._size, hotspot_x=hx, hotspot_y=hy)
            if hc:
                hlist.append(hc)
        # Keep USER handle count modest: retain at most 2 active moods per slot
        if len(self._slot_handles) > len(_CURSOR_SLOTS) * 2 + 4:
            drop_keys = [k for k in self._slot_handles if k[1] != state_key]
            for dk in drop_keys[:len(_CURSOR_SLOTS)]:
                for h in self._slot_handles.pop(dk, []):
                    try:
                        self._user32.DestroyCursor(h)
                    except Exception:
                        pass
        self._slot_handles[key] = hlist
        return hlist

    def _apply_secondary_slots(
        self,
        state_key: str,
        elapsed: float,
        primary_only: bool,
        max_new_bakes: int = 1,
    ) -> None:
        if not self._user32 or state_key == CURSOR_OFFLINE:
            return
        if not self._slot_sources:
            self._ensure_slot_sources()
        duration = _LOOP_DURATION_S.get(state_key, 1.55)
        bakes_done = 0
        for _, ocr_id, _ in _CURSOR_SLOTS:
            if primary_only and ocr_id not in _PRIMARY_SLOT_OCRS:
                continue
            key = (ocr_id, state_key)
            if key not in self._slot_handles:
                if bakes_done >= max_new_bakes:
                    continue
                bakes_done += 1
            hlist = self._get_or_bake_slot(ocr_id, state_key)
            if not hlist:
                continue
            idx = int((elapsed / duration) * len(hlist)) % len(hlist)
            if self._last_slot_idx.get(key) == idx:
                continue
            self._last_slot_idx[key] = idx
            copy_h = self._user32.CopyIcon(hlist[idx])
            if copy_h:
                if self._user32.SetSystemCursor(copy_h, ocr_id):
                    self._custom_active = True
                else:
                    self._user32.DestroyCursor(copy_h)

    def stop(self) -> None:
        self._running = False
        self.restore()
        if self._user32:
            for hlist in self._handles.values():
                for h in hlist:
                    try:
                        self._user32.DestroyCursor(h)
                    except Exception:
                        pass
        self._handles.clear()
        self._destroy_slot_handles()

    def _loop(self) -> None:
        last_state = CURSOR_OFFLINE
        last_idx = -1
        last_sec_swap = 0.0
        last_all_types = bool(self._get_all_types())
        state_t0 = time.perf_counter()
        timer_hi = False
        try:
            while self._running:
                sleep_s = 0.15
                try:
                    want_fps = int(self._get_fps())
                    if want_fps in VALID_CURSOR_FPS and want_fps != self._loaded_fps:
                        with self._lock:
                            self._load_handles_for_fps(want_fps)
                            self._destroy_slot_handles()
                        last_idx = -1

                    all_types = bool(self._get_all_types())
                    if last_all_types and not all_types:
                        with self._lock:
                            self._restore_stock_unlocked()
                        last_idx = -1
                    last_all_types = all_types

                    enabled = bool(self._is_enabled())
                    with self._lock:
                        desired = self._state if enabled else CURSOR_OFFLINE

                    idle_s = float(self._get_idle_s())
                    want_hi_timer = (desired != CURSOR_OFFLINE) and (idle_s < 8.0) and (self._loaded_fps >= 30)
                    if not want_hi_timer and timer_hi:
                        _set_timer_res(False)
                        timer_hi = False
                    elif want_hi_timer and not timer_hi:
                        _set_timer_res(True)
                        timer_hi = True

                    if desired != last_state:
                        self._play_morph(last_state, desired, self._loaded_fps)
                        last_state = desired
                        last_idx = -1
                        last_sec_swap = 0.0
                        last_pri_swap = 0.0
                        self._last_slot_idx.clear()
                        state_t0 = time.perf_counter()
                        if desired != CURSOR_OFFLINE and all_types:
                            # Immediately style primary cursors (Hand/IBeam) and bake utility slots gradually
                            with self._lock:
                                self._ensure_slot_sources()
                                self._apply_secondary_slots(desired, 0.0, primary_only=True, max_new_bakes=len(_PRIMARY_SLOT_OCRS))
                                last_pri_swap = time.perf_counter()

                    with self._lock:
                        if desired == CURSOR_OFFLINE or desired not in self._handles:
                            if self._custom_active:
                                self._restore_stock_unlocked()
                            sleep_s = 0.25 if idle_s < 30.0 else 0.60
                        elif idle_s >= 30.0:
                            # User idle >= 30s: pause animation completely (0 GDI swaps, instant wake!)
                            sleep_s = 0.35
                        else:
                            hlist = self._handles[desired]
                            duration = _LOOP_DURATION_S.get(desired, 1.55)
                            elapsed = (time.perf_counter() - state_t0) % duration
                            idx = int((elapsed / duration) * len(hlist)) % len(hlist)
                            if idx != last_idx:
                                last_idx = idx
                                copy_h = self._user32.CopyIcon(hlist[idx])
                                if copy_h:
                                    if self._user32.SetSystemCursor(copy_h, _OCR_NORMAL):
                                        self._custom_active = True
                                    else:
                                        self._user32.DestroyCursor(copy_h)
                                if all_types:
                                    now_p = time.perf_counter()
                                    if (now_p - last_sec_swap) >= 0.14:
                                        self._apply_secondary_slots(desired, elapsed, primary_only=False, max_new_bakes=1)
                                        last_sec_swap = now_p
                                        last_pri_swap = now_p
                                    elif (now_p - last_pri_swap) >= 0.065:
                                        self._apply_secondary_slots(desired, elapsed, primary_only=True, max_new_bakes=1)
                                        last_pri_swap = now_p
                            if idle_s >= 8.0:
                                sleep_s = 0.09  # calm ~11 FPS while reading / watching
                            else:
                                sleep_s = max(0.012, 1.0 / max(20, self._loaded_fps))
                except Exception:
                    sleep_s = 0.20
                time.sleep(sleep_s)
        finally:
            if timer_hi:
                _set_timer_res(False)
