"""Razor-sharp, zero-lag bare mono cursor thought & response whisper.

Feel:
- Zero box, zero border, zero stroke around text or icons!
- Crisp bold 1:1 native-DPI monospace text with ONLY a tiny subtle drop shadow on dark/mid
  backgrounds (and clean pure ink on bright white).
- Two ultra-tiny leading thought dots connect the cursor wing to the text.
- Brief (~180ms) `·` `··` `···` think beat, then snaps into the crisp response locked directly
  to the cursor at ~120 Hz via SetWindowPos (no spring rubberband, no per-frame bitmap upload).
- Click-through (WS_EX_TRANSPARENT), zero focus stealing, monitor-aware edge flip.
"""

from __future__ import annotations

import ctypes
import os
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable

from PIL import Image, ImageDraw, ImageFilter, ImageFont

GLYPH_WARN = "warn"
GLYPH_TOR = "tor"
GLYPH_SCAN = "scan"
GLYPH_ROUTER = "router"
GLYPH_OK = "ok"
GLYPH_WIFI = "wifi"

VALID_WHISPER_STYLES = ("rail", "chip", "chain", "term", "capsule")

_GLYPH_TEXT_COLORS: dict[str, tuple[tuple[int, int, int], tuple[int, int, int]]] = {
    GLYPH_WARN:   ((255, 118, 138), (190, 18, 60)),
    GLYPH_TOR:    ((232, 121, 249), (134, 25, 143)),
    GLYPH_SCAN:   ((251, 146, 60),  (194, 65, 12)),
    GLYPH_ROUTER: ((255, 118, 138), (159, 18, 57)),
    GLYPH_WIFI:   ((253, 224, 71),  (133, 77, 14)),
    GLYPH_OK:     ((52, 211, 153),  (4, 120, 87)),
}

_GLYPH_META: dict[str, tuple[str, str, str]] = {
    GLYPH_WARN:   ("threat",   "check",   "WARN"),
    GLYPH_TOR:    ("tor gate", "blocked", "SEAL"),
    GLYPH_SCAN:   ("radar",    "scan",    "SCAN"),
    GLYPH_ROUTER: ("gateway",  "check",   "GW"),
    GLYPH_WIFI:   ("wifi",     "lan",     "LAN"),
    GLYPH_OK:     ("ok",       "safe",    "SAFE"),
}


@dataclass(frozen=True)
class WhisperMsg:
    text: str
    glyph: str = GLYPH_WARN
    duration_s: float = 3.6
    instant: bool = False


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


def get_dpi_scale(x: int | None = None, y: int | None = None) -> float:
    if os.name != "nt":
        return 1.0
    if x is not None and y is not None:
        try:
            class _PT(ctypes.Structure):
                _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]
            u = ctypes.windll.user32
            sh = ctypes.windll.shcore
            u.MonitorFromPoint.argtypes = [_PT, ctypes.c_ulong]
            u.MonitorFromPoint.restype = ctypes.c_void_p
            sh.GetDpiForMonitor.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
            hmon = u.MonitorFromPoint(_PT(int(x), int(y)), 2)
            if hmon:
                dx = ctypes.c_uint(0)
                dy = ctypes.c_uint(0)
                if sh.GetDpiForMonitor(hmon, 0, ctypes.byref(dx), ctypes.byref(dy)) == 0 and 72 <= dx.value <= 288:
                    return dx.value / 96.0
        except Exception:
            pass
    try:
        dpi = int(ctypes.windll.user32.GetDpiForSystem())
        if 72 <= dpi <= 288:
            return dpi / 96.0
    except Exception:
        pass
    return 1.0


def _load_mono_font(size_px: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in (
        r"C:\Windows\Fonts\consolab.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
    ):
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size_px)
            except OSError:
                continue
    return ImageFont.load_default()


def _render_glyph_icon(size: int, glyph: str, col: tuple[int, int, int, int], cut: tuple[int, int, int, int]) -> Image.Image:
    ss = 3
    s = size * ss
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    cx, cy = s // 2, s // 2
    r = int(s * 0.42)
    sw = max(2, int(round(1.6 * ss * (size / 13.0))))

    if glyph == GLYPH_WARN:
        tri = [(cx, cy - r), (cx + r, cy + r - ss), (cx - r, cy + r - ss)]
        d.polygon(tri, fill=col)
        d.line([(cx, cy - r // 2 + ss), (cx, cy + int(r * 0.25))], fill=cut, width=max(2, int(1.5 * ss)))
        dot_r = max(1, int(0.85 * ss))
        dot_y = cy + int(r * 0.56)
        d.ellipse((cx - dot_r, dot_y - dot_r, cx + dot_r, dot_y + dot_r), fill=cut)
    elif glyph == GLYPH_TOR:
        d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=col, width=sw)
        ir = int(r * 0.58)
        d.ellipse((cx - ir, cy - ir, cx + ir, cy + ir), outline=col, width=max(2, sw - 1))
        d.line([(cx - r + ss, cy + r - ss), (cx + r - ss, cy - r + ss)], fill=col, width=sw)
    elif glyph == GLYPH_SCAN:
        d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=col, width=sw)
        d.line([(cx - r - ss, cy), (cx + r + ss, cy)], fill=col, width=max(2, sw - 1))
        d.line([(cx, cy - r - ss), (cx, cy + r + ss)], fill=col, width=max(2, sw - 1))
        dr = max(2, int(1.1 * ss))
        d.ellipse((cx - dr, cy - dr, cx + dr, cy + dr), fill=col)
    elif glyph == GLYPH_ROUTER:
        dia = [(cx, cy - r), (cx + r, cy), (cx, cy + r), (cx - r, cy)]
        d.polygon(dia, outline=col, width=sw)
        dr = max(2, int(1.1 * ss))
        d.ellipse((cx - dr, cy - dr, cx + dr, cy + dr), fill=col)
    elif glyph == GLYPH_WIFI:
        d.arc((cx - r, cy - int(r * 0.8), cx + r, cy + int(r * 1.2)), 215, 325, fill=col, width=sw)
        ir = int(r * 0.6)
        d.arc((cx - ir, cy - int(r * 0.35), cx + ir, cy + int(r * 1.1)), 215, 325, fill=col, width=max(2, sw - 1))
        dr = max(2, int(1.0 * ss))
        d.ellipse((cx - dr, cy + r - dr * 2, cx + dr, cy + r), fill=col)
    else:
        d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=col, width=sw)
        d.line(
            [(cx - int(r * 0.45), cy + int(r * 0.05)), (cx - int(r * 0.10), cy + int(r * 0.42)), (cx + int(r * 0.50), cy - int(r * 0.35))],
            fill=col,
            width=sw,
        )

    return im.resize((size, size), Image.Resampling.LANCZOS)


def _draw_thought_dots(
    draw: ImageDraw.ImageDraw,
    x_edge: int,
    cy: int,
    sc: float,
    fg_rgba: tuple[int, int, int, int],
    shadow_rgba: tuple[int, int, int, int] | None,
    flipped_left: bool = False,
) -> None:
    """Draw 2 ultra-tiny crisp thought dots (no stroke, optional 1px drop shadow)."""
    r1 = max(1, int(round(1.0 * sc)))
    r2 = max(1, int(round(1.6 * sc)))
    if not flipped_left:
        pts = [(x_edge + r1 + 1, cy + int(round(2.0 * sc)), r1), (x_edge + int(round(6.2 * sc)), cy, r2)]
    else:
        pts = [(x_edge - r1 - 1, cy + int(round(2.0 * sc)), r1), (x_edge - int(round(6.2 * sc)), cy, r2)]
    if shadow_rgba is not None:
        for cx, dy, r in pts:
            draw.ellipse((cx - r + 1, dy - r + 1, cx + r + 1, dy + r + 1), fill=shadow_rgba)
    for cx, dy, r in pts:
        draw.ellipse((cx - r, dy - r, cx + r, dy + r), fill=fg_rgba)


def _load_mono_regular_font(size_px: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in (
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        r"C:\Windows\Fonts\consolab.ttf",
    ):
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size_px)
            except OSError:
                continue
    return ImageFont.load_default()


def _glow_dot_layer(
    size: int,
    dot_d: int,
    rgb: tuple[int, int, int],
    on_light_bg: bool = False,
) -> Image.Image:
    """Crisp 3x-supersampled glowing live status dot (no hard pixel stair-step)."""
    ss = 3
    s = size * ss
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    c = s / 2.0
    if not on_light_bg:
        halo = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        hr = (dot_d * 0.85) * ss
        ImageDraw.Draw(halo).ellipse((c - hr, c - hr, c + hr, c + hr), fill=(*rgb, 78))
        halo = halo.filter(ImageFilter.GaussianBlur(radius=1.35 * ss))
        im = Image.alpha_composite(im, halo)
    cd = ImageDraw.Draw(im)
    r = (dot_d * 0.5) * ss
    cd.ellipse((c - r, c - r, c + r, c + r), fill=(*rgb, 255))
    # Tiny specular pinpoint inside dot
    sr = max(1.0, r * 0.34)
    cd.ellipse((c - r * 0.32 - sr, c - r * 0.34 - sr, c - r * 0.32 + sr, c - r * 0.34 + sr), fill=(255, 255, 255, 165))
    return im.resize((size, size), Image.Resampling.LANCZOS)


def _rounded_panel(
    w: int,
    h: int,
    radius: int,
    fill_rgba: tuple[int, int, int, int],
    sheen_rgba: tuple[int, int, int, int] | None = None,
    shadow_alpha: int = 90,
    accent_rgb: tuple[int, int, int] | None = None,
    on_light_bg: bool = False,
) -> tuple[Image.Image, int]:
    """Render an Apple-grade 3x-SS frosted obsidian/light glass panel with specular top edge."""
    pad = 5
    ss = 3
    cw, ch = (w + pad * 2) * ss, (h + pad * 2) * ss
    out = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    px0, py0, px1, py1 = pad * ss, pad * ss, (pad + w) * ss - 1, (pad + h) * ss - 1
    r = max(2, radius * ss)

    # Dual-layer optical shadow (soft ambient + tighter contact shadow)
    if shadow_alpha > 0:
        sh_far = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
        ImageDraw.Draw(sh_far).rounded_rectangle((px0, py0 + 2.6 * ss, px1, py1 + 2.6 * ss), radius=r, fill=(0, 0, 0, int(shadow_alpha * 0.72)))
        sh_far = sh_far.filter(ImageFilter.GaussianBlur(radius=2.1 * ss))
        out = Image.alpha_composite(out, sh_far)
        sh_near = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
        ImageDraw.Draw(sh_near).rounded_rectangle((px0, py0 + 1.0 * ss, px1, py1 + 1.0 * ss), radius=r, fill=(0, 0, 0, int(shadow_alpha * 0.55)))
        sh_near = sh_near.filter(ImageFilter.GaussianBlur(radius=0.8 * ss))
        out = Image.alpha_composite(out, sh_near)

    # Mask for crisp rounded glass body
    mask = Image.new("L", (cw, ch), 0)
    ImageDraw.Draw(mask).rounded_rectangle((px0, py0, px1, py1), radius=r, fill=255)

    # Subtle vertical sheen gradient (slightly brighter top -> deeper bottom, real glass depth!)
    grad = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grad)
    r0, g0, b0, a0 = fill_rgba
    bh = max(1, py1 - py0)
    for row in range(py0, py1 + 1):
        t = (row - py0) / bh
        if on_light_bg:
            lift = int(round((1.0 - t) * 6))
            gd.line([(px0, row), (px1, row)], fill=(min(255, r0 + lift), min(255, g0 + lift), min(255, b0 + lift), a0))
        else:
            lift = int(round((1.0 - t) * 16))
            gd.line([(px0, row), (px1, row)], fill=(min(255, r0 + lift), min(255, g0 + lift + 1), min(255, b0 + lift + 4), a0))
    # Faint accent tint wash along top edge for unmistakable mood cohesion
    if accent_rgb is not None and not on_light_bg:
        wash = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
        ImageDraw.Draw(wash).ellipse((px0 - 6 * ss, py0 - 8 * ss, px0 + int(w * 0.65) * ss, py0 + 12 * ss), fill=(*accent_rgb, 26))
        wash = wash.filter(ImageFilter.GaussianBlur(radius=2.8 * ss))
        grad = Image.alpha_composite(grad, wash)

    body = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    body.paste(grad, (0, 0), mask)
    out = Image.alpha_composite(out, body)

    # Razor hairline perimeter + crisp top specular rim highlight (never a chunky border!)
    edge = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    ed = ImageDraw.Draw(edge)
    if sheen_rgba is not None:
        ed.rounded_rectangle((px0, py0, px1, py1), radius=r, outline=sheen_rgba, width=ss)
    # Specular top-edge reflection line clipped cleanly inside the rounded mask
    spec_col = (255, 255, 255, 210) if on_light_bg else (255, 255, 255, 58)
    inset_x = min(r, max(4 * ss, (px1 - px0) // 6))
    spec_layer = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    ImageDraw.Draw(spec_layer).line([(px0 + inset_x, py0 + ss), (px1 - inset_x, py0 + ss)], fill=spec_col, width=max(1, ss - 1))
    edge = Image.alpha_composite(edge, spec_layer)
    clipped_edge = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    clipped_edge.paste(edge, (0, 0), mask)
    out = Image.alpha_composite(out, clipped_edge)
    return out.resize((w + pad * 2, h + pad * 2), Image.Resampling.LANCZOS), pad


def _text_size(font: ImageFont.FreeTypeFont | ImageFont.ImageFont, s: str) -> tuple[int, int, int, int]:
    tmp = Image.new("RGBA", (8, 8))
    b = ImageDraw.Draw(tmp).textbbox((0, 0), s, font=font)
    return b[2] - b[0], b[3] - b[1], b[0], b[1]


def _draw_dots_tether(
    draw: ImageDraw.ImageDraw,
    x_edge: int,
    cy: int,
    sc: float,
    col_rgb: tuple[int, int, int],
    flipped_left: bool,
) -> None:
    r1 = max(1, int(round(1.0 * sc)))
    r2 = max(1, int(round(1.7 * sc)))
    if not flipped_left:
        pts = [(x_edge + r1 + 1, cy + int(round(1.8 * sc)), r1), (x_edge + int(round(6.6 * sc)), cy, r2)]
    else:
        pts = [(x_edge - r1 - 1, cy + int(round(1.8 * sc)), r1), (x_edge - int(round(6.6 * sc)), cy, r2)]
    for i, (cx, dy, r) in enumerate(pts):
        draw.ellipse((cx - r, dy - r, cx + r, dy + r), fill=(*col_rgb, 185 if i == 0 else 235))


def render_whisper_pill(
    text: str,
    glyph: str = GLYPH_WARN,
    on_light_bg: bool = False,
    scale: float | None = None,
    flipped_left: bool = False,
    shadow: bool | None = None,
    style: str = "chip",
) -> Image.Image:
    """Render any of cursor.me's 5 crisp 1:1 native-DPI popup styles (default: 'chip' / 02)."""
    st = style if style in VALID_WHISPER_STYLES else "chip"
    clean = (text or "").strip()[:32]
    sc = scale if scale is not None else get_dpi_scale()
    dark_rgb, light_rgb = _GLYPH_TEXT_COLORS.get(glyph, _GLYPH_TEXT_COLORS[GLYPH_WARN])
    fg_rgb = light_rgb if on_light_bg else dark_rgb
    ink = (15, 23, 42, 255) if on_light_bg else (248, 250, 252, 255)
    dim = (15, 23, 42, 150) if on_light_bg else (248, 250, 252, 148)
    tag_lbl, tip_lbl, badge_lbl = _GLYPH_META.get(glyph, _GLYPH_META[GLYPH_WARN])

    f_main = _load_mono_font(max(12, int(round(11.0 * sc))))
    f_sub = _load_mono_regular_font(max(10, int(round(9.3 * sc))))
    f_badge = _load_mono_font(max(10, int(round(8.8 * sc))))
    tw, th, bx, by = _text_size(f_main, clean)
    dots_w = max(12, int(round(11.5 * sc)))
    use_sh = (not on_light_bg) if shadow is None else bool(shadow)
    drop_sh = ((0, 0, 0, 145) if not on_light_bg else (0, 0, 0, 38)) if use_sh else None

    if st == "rail":
        # 01 // Razor rail: vertical glowing gradient bar + crisp bold/regular 2-line mono (no box)
        hdr = f"{tag_lbl} · {tip_lbl}"
        hw, hh, hbx, hby = _text_size(f_sub, hdr)
        bar_w = max(2, int(round(2.4 * sc)))
        gap = max(6, int(round(5.5 * sc)))
        content_w = max(tw, hw)
        h = hh + th + int(round(15 * sc))
        w = dots_w + bar_w + gap + content_w + 5
        out = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        d = ImageDraw.Draw(out)
        mid_y = h // 2
        if flipped_left:
            _draw_dots_tether(d, w - 1, mid_y, sc, fg_rgb, True)
            bar_x = w - dots_w - bar_w
            tx0 = bar_x - gap - content_w
        else:
            _draw_dots_tether(d, 0, mid_y, sc, fg_rgb, False)
            bar_x = dots_w
            tx0 = bar_x + bar_w + gap
        # Rounded gradient accent bar
        for yy in range(2, h - 2):
            t_b = (yy - 2) / max(1, h - 5)
            al = int(round(250 * (1.0 - 0.55 * t_b)))
            d.rectangle((bar_x, yy, bar_x + bar_w - 1, yy), fill=(*fg_rgb, al))
        hy = 2 - hby
        my = 2 + hh + int(round(4 * sc)) - by
        hx = tx0 + (content_w - hw if flipped_left else 0) - hbx
        mx = tx0 + (content_w - tw if flipped_left else 0) - bx
        if drop_sh:
            d.text((hx + 1, hy + 1), hdr, fill=drop_sh, font=f_sub)
            d.text((mx + 1, my + 1), clean, fill=drop_sh, font=f_main)
        d.text((hx, hy), hdr, fill=(*fg_rgb, 240), font=f_sub)
        d.text((mx, my), clean, fill=ink, font=f_main)
        ttl_y = h - 3
        d.rectangle((tx0, ttl_y, tx0 + content_w, ttl_y + 1), fill=(*fg_rgb, 70))
        d.rectangle((tx0, ttl_y, tx0 + int(content_w * 0.72), ttl_y + 1), fill=(*fg_rgb, 235))
        return out

    if st == "chain":
        # 03 // Obsidian Blade: architectural 2-line glass card + left gradient spine + hairline TTL
        hdr_l = f"{tag_lbl} · {tip_lbl}"
        hdr_r = "alt+i" if glyph in (GLYPH_WARN, GLYPH_TOR, GLYPH_ROUTER) else "cursor.me"
        lw, lh, lbx, lby = _text_size(f_sub, hdr_l)
        rw, rh, rbx, rby = _text_size(f_sub, hdr_r)
        pad_x = max(9, int(round(9.0 * sc)))
        pad_y = max(6, int(round(6.0 * sc)))
        spine_w = max(2, int(round(2.5 * sc)))
        inner_w = max(tw, lw + rw + int(round(18 * sc)))
        pw = spine_w + pad_x * 2 + inner_w
        ph = pad_y * 2 + lh + th + int(round(6 * sc))
        bg = (255, 255, 255, 238) if on_light_bg else (11, 13, 19, 234)
        sheen = (15, 23, 42, 24) if on_light_bg else (255, 255, 255, 24)
        card, pad = _rounded_panel(pw, ph, int(round(8 * sc)), bg, sheen, 46 if on_light_bg else 112, accent_rgb=fg_rgb, on_light_bg=on_light_bg)
        total_w = dots_w + card.width
        out = Image.new("RGBA", (total_w, card.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(out)
        if flipped_left:
            out.alpha_composite(card, (0, 0))
            _draw_dots_tether(d, card.width - pad + 1, card.height // 2, sc, fg_rgb, True)
            ox = pad
            sx0 = ox + pw - spine_w - max(2, int(round(3 * sc)))
            tx = ox + pad_x
        else:
            _draw_dots_tether(d, 0, card.height // 2, sc, fg_rgb, False)
            out.alpha_composite(card, (dots_w, 0))
            ox = dots_w + pad
            sx0 = ox + max(2, int(round(3 * sc)))
            tx = ox + spine_w + pad_x + 1
        oy = pad
        # Gradient vertical blade spine
        sp_top = oy + pad_y - 1
        sp_bot = oy + ph - pad_y + 1
        for yy in range(sp_top, sp_bot):
            tb = (yy - sp_top) / max(1, sp_bot - sp_top)
            d.rectangle((sx0, yy, sx0 + spine_w - 1, yy), fill=(*fg_rgb, int(round(255 * (1.0 - 0.62 * tb)))))
        d.text((tx - lbx, oy + pad_y - lby), hdr_l, fill=(*fg_rgb, 248), font=f_sub)
        d.text((tx + inner_w - rw - rbx, oy + pad_y - rby), hdr_r, fill=dim, font=f_sub)
        d.text((tx - bx, oy + pad_y + lh + int(round(4 * sc)) - by), clean, fill=ink, font=f_main)
        by_ttl = oy + ph - 3
        inset = max(7, int(round(8 * sc)))
        span = max(10, pw - inset * 2)
        d.rectangle((ox + inset, by_ttl, ox + inset + span, by_ttl + 1), fill=(*fg_rgb, 55))
        d.rectangle((ox + inset, by_ttl, ox + inset + int(span * 0.72), by_ttl + 1), fill=(*fg_rgb, 230))
        return out

    if st == "term":
        # 04 // Nothing Matrix Blade: sleek OLED glass card + tinted vector badge + dot progress meter
        sub_line = f"> {tag_lbl}"
        bw, bh, bbx, bby = _text_size(f_badge, badge_lbl)
        b_px = max(4, int(round(4.5 * sc)))
        b_py = max(2, int(round(1.5 * sc)))
        b_chip_w = bw + b_px * 2
        b_chip_h = bh + b_py * 2
        sw, sh_, sbx, sby = _text_size(f_sub, sub_line)
        dot_gap = max(3, int(round(3.2 * sc)))
        dot_r = max(1, int(round(1.6 * sc)))
        dots_grp_w = 5 * (dot_r * 2) + 4 * dot_gap
        gap = max(6, int(round(6.0 * sc)))
        pad_x = max(8, int(round(8.5 * sc)))
        pad_y = max(6, int(round(5.5 * sc)))
        row1_w = b_chip_w + gap + tw
        row2_w = sw + int(round(16 * sc)) + dots_grp_w
        inner_w = max(row1_w, row2_w)
        pw = pad_x * 2 + inner_w
        ph = pad_y * 2 + max(th, b_chip_h) + sh_ + int(round(5 * sc))
        bg = (252, 253, 255, 240) if on_light_bg else (4, 5, 8, 242)
        sheen = (15, 23, 42, 34) if on_light_bg else (255, 255, 255, 34)
        card, pad = _rounded_panel(pw, ph, int(round(5 * sc)), bg, sheen, 44 if on_light_bg else 118, accent_rgb=fg_rgb, on_light_bg=on_light_bg)
        out = Image.new("RGBA", (dots_w + card.width, card.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(out)
        if flipped_left:
            out.alpha_composite(card, (0, 0))
            _draw_dots_tether(d, card.width - pad + 1, card.height // 2, sc, fg_rgb, True)
            ox = pad
        else:
            _draw_dots_tether(d, 0, card.height // 2, sc, fg_rgb, False)
            out.alpha_composite(card, (dots_w, 0))
            ox = dots_w + pad
        oy = pad
        tx = ox + pad_x
        top_row_h = max(th, b_chip_h)
        by0 = oy + pad_y + (top_row_h - b_chip_h) // 2
        d.rounded_rectangle((tx, by0, tx + b_chip_w, by0 + b_chip_h), radius=max(2, int(round(2.5 * sc))), fill=(*fg_rgb, 42 if not on_light_bg else 30), outline=(*fg_rgb, 115), width=1)
        d.text((tx + b_px - bbx, by0 + b_py - bby), badge_lbl, fill=(*fg_rgb, 255), font=f_badge)
        d.text((tx + b_chip_w + gap - bx, oy + pad_y + (top_row_h - th) // 2 - by), clean, fill=ink, font=f_main)
        ry2 = oy + pad_y + top_row_h + int(round(4 * sc))
        d.text((tx - sbx, ry2 - sby), sub_line, fill=dim, font=f_sub)
        # 5 sleek geometric Nothing-style progress dots right-aligned on row 2
        dx0 = ox + pw - pad_x - dots_grp_w
        dcy = ry2 + sh_ // 2
        lit_cnt = 4 if glyph in (GLYPH_WARN, GLYPH_TOR, GLYPH_ROUTER) else 3
        for di in range(5):
            cx_d = dx0 + di * (dot_r * 2 + dot_gap) + dot_r
            col_d = (*fg_rgb, 235 if di < lit_cnt else 62)
            d.ellipse((cx_d - dot_r, dcy - dot_r, cx_d + dot_r, dcy + dot_r), fill=col_d)
        return out

    if st == "capsule":
        # 05 // Liquid Glass Tag: sleek frosted pill with glowing icon chip + muted hint
        tip_txt = f"· {tip_lbl}"
        aw, ah, abx, aby = _text_size(f_sub, tip_txt)
        chip_d = max(17, int(round(17 * sc)))
        pad_l = max(5, int(round(5 * sc)))
        pad_r = max(10, int(round(10 * sc)))
        gap = max(6, int(round(6 * sc)))
        pw = pad_l + chip_d + gap + tw + gap + aw + pad_r
        ph = max(chip_d + int(round(8 * sc)), th + int(round(12 * sc)))
        bg = (255, 255, 255, 234) if on_light_bg else (14, 16, 22, 214)
        sheen = (15, 23, 42, 26) if on_light_bg else (255, 255, 255, 36)
        card, pad = _rounded_panel(pw, ph, ph // 2, bg, sheen, 42 if on_light_bg else 108, accent_rgb=fg_rgb, on_light_bg=on_light_bg)
        out = Image.new("RGBA", (dots_w + card.width, card.height), (0, 0, 0, 0))
        d = ImageDraw.Draw(out)
        if flipped_left:
            out.alpha_composite(card, (0, 0))
            _draw_dots_tether(d, card.width - pad + 1, card.height // 2, sc, fg_rgb, True)
            ox = pad
        else:
            _draw_dots_tether(d, 0, card.height // 2, sc, fg_rgb, False)
            out.alpha_composite(card, (dots_w, 0))
            ox = dots_w + pad
        oy = pad
        cx0 = ox + pad_l
        cy0 = oy + (ph - chip_d) // 2
        d.ellipse((cx0, cy0, cx0 + chip_d, cy0 + chip_d), fill=(*fg_rgb, 44), outline=(*fg_rgb, 110), width=1)
        ic_sz = max(10, int(round(chip_d * 0.60)))
        ic_cut = (255, 255, 255, 255) if on_light_bg else (13, 14, 20, 255)
        ic_img = _render_glyph_icon(ic_sz, glyph, (*fg_rgb, 255), ic_cut)
        out.alpha_composite(ic_img, (cx0 + (chip_d - ic_sz) // 2, cy0 + (chip_d - ic_sz) // 2))
        tx = cx0 + chip_d + gap
        d.text((tx - bx, oy + (ph - th) // 2 - by), clean, fill=ink, font=f_main)
        d.text((tx + tw + gap - abx, oy + (ph - ah) // 2 - aby), tip_txt, fill=dim, font=f_sub)
        return out

    # Default: "chip" (02 // Frosted Dynamic Island pill with glowing dot + verdict tag + TTL bar)
    dot_d = max(6, int(round(6.2 * sc)))
    dot_box = dot_d + max(6, int(round(6 * sc)))
    kw, kh, kbx, kby = _text_size(f_badge, tip_lbl)
    tag_px = max(6, int(round(6 * sc)))
    tag_py = max(2, int(round(2 * sc)))
    tag_w = kw + tag_px * 2
    tag_h = kh + tag_py * 2
    pad_l = max(7, int(round(7 * sc)))
    pad_r = max(9, int(round(9 * sc)))
    pad_y = max(6, int(round(6 * sc)))
    gap = max(5, int(round(5.5 * sc)))
    pw = pad_l + dot_box + gap - 2 + tw + gap + tag_w + pad_r
    ph = max(th + pad_y * 2 + 4, tag_h + pad_y * 2 + 2)
    bg = (255, 255, 255, 238) if on_light_bg else (10, 11, 16, 236)
    sheen = (15, 23, 42, 24) if on_light_bg else (255, 255, 255, 30)
    card, pad = _rounded_panel(pw, ph, ph // 2, bg, sheen, 46 if on_light_bg else 114, accent_rgb=fg_rgb, on_light_bg=on_light_bg)
    out = Image.new("RGBA", (dots_w + card.width, card.height), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    if flipped_left:
        out.alpha_composite(card, (0, 0))
        _draw_dots_tether(d, card.width - pad + 1, card.height // 2, sc, fg_rgb, True)
        ox = pad
    else:
        _draw_dots_tether(d, 0, card.height // 2, sc, fg_rgb, False)
        out.alpha_composite(card, (dots_w, 0))
        ox = dots_w + pad
    oy = pad
    # Crisp 3x-SS glowing live status dot
    dot_im = _glow_dot_layer(dot_box, dot_d, fg_rgb, on_light_bg=on_light_bg)
    out.alpha_composite(dot_im, (ox + pad_l, oy + (ph - dot_box) // 2))
    tx = ox + pad_l + dot_box + gap - 2
    d.text((tx - bx, oy + (ph - th) // 2 - by - 1), clean, fill=ink, font=f_main)
    kx = tx + tw + gap
    ky = oy + (ph - tag_h) // 2 - 1
    d.rounded_rectangle((kx, ky, kx + tag_w, ky + tag_h), radius=tag_h // 2, fill=(*fg_rgb, 42 if not on_light_bg else 30))
    d.text((kx + tag_px - kbx, ky + tag_py - kby), tip_lbl, fill=(*fg_rgb, 255), font=f_badge)
    # Inset ultra-thin bottom TTL progress line
    ttl_inset = max(14, ph // 2 + 2)
    ttl_span = max(12, pw - ttl_inset * 2)
    ttl_y = oy + ph - 3
    d.rectangle((ox + ttl_inset, ttl_y, ox + ttl_inset + ttl_span, ttl_y + 1), fill=(*fg_rgb, 52))
    d.rectangle((ox + ttl_inset, ttl_y, ox + ttl_inset + int(ttl_span * 0.72), ttl_y + 1), fill=(*fg_rgb, 235))
    return out


def render_thinking_dots(
    dot_count: int = 3,
    glyph: str = GLYPH_WARN,
    on_light_bg: bool = False,
    scale: float | None = None,
    flipped_left: bool = False,
    shadow: bool | None = None,
) -> Image.Image:
    """Tiny crisp 'cursor thinking' beat (zero stroke, subtle drop shadow only when needed)."""
    sc = scale if scale is not None else get_dpi_scale()
    w = max(28, int(round(32 * sc)))
    h = max(16, int(round(18 * sc)))
    dark_rgb, light_rgb = _GLYPH_TEXT_COLORS.get(glyph, _GLYPH_TEXT_COLORS[GLYPH_WARN])
    fg_rgb = light_rgb if on_light_bg else dark_rgb
    use_shadow = (not on_light_bg) if shadow is None else bool(shadow)
    shadow_rgba = ((0, 0, 0, 145) if not on_light_bg else (0, 0, 0, 42)) if use_shadow else None

    out = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(out)
    mid_y = h // 2
    radii = [max(1, int(round(1.1 * sc))), max(1, int(round(1.7 * sc))), max(2, int(round(2.3 * sc)))]
    xs = [int(round(4 * sc)), int(round(11 * sc)), int(round(19 * sc))]
    ys = [mid_y + int(round(2 * sc)), mid_y, mid_y - int(round(1.2 * sc))]
    count = max(1, min(3, dot_count))
    if shadow_rgba is not None:
        for i in range(count):
            x = (w - xs[i]) if flipped_left else xs[i]
            r = radii[i]
            d.ellipse((x - r + 1, ys[i] - r + 1, x + r + 1, ys[i] + r + 1), fill=shadow_rgba)
    for i in range(count):
        x = (w - xs[i]) if flipped_left else xs[i]
        r = radii[i]
        d.ellipse((x - r, ys[i] - r, x + r, ys[i] + r), fill=(*fg_rgb, 245))
    return out


def render_whisper_sheet(out_path: str, scale: float = 1.25) -> None:
    """Preview showing comet cursor + thought dots + zero-stroke razor-sharp text."""
    from .cursor_skin import CURSOR_DANGER, CURSOR_IDLE_NET, render_cursor_frame
    samples = [
        ("fake link · close tab", GLYPH_WARN, CURSOR_DANGER),
        ("tor blocked · 9050", GLYPH_TOR, CURSOR_DANGER),
        ("port scan · 198.51.x", GLYPH_SCAN, CURSOR_DANGER),
        ("github.com · ok", GLYPH_OK, CURSOR_IDLE_NET),
    ]
    cw = int(285 * scale)
    rh = int(42 * scale)
    sheet = Image.new("RGBA", (cw * 3, len(samples) * rh + 18), (0, 0, 0, 255))
    d = ImageDraw.Draw(sheet)
    d.rectangle((cw, 0, cw * 2, sheet.height), fill=(52, 68, 96, 255))
    d.rectangle((cw * 2, 0, cw * 3, sheet.height), fill=(248, 249, 250, 255))
    csz = int(round(32 * scale))
    ox = int(round(14 * scale))
    for i, (txt, g, cstate) in enumerate(samples):
        y = 10 + i * rh
        cur = render_cursor_frame(cstate, 3, size=csz)
        p_dark = render_whisper_pill(txt, g, on_light_bg=False, scale=scale)
        p_mid = render_whisper_pill(txt, g, on_light_bg=False, scale=scale, shadow=True)
        p_light = render_whisper_pill(txt, g, on_light_bg=True, scale=scale, shadow=False)
        for col_i, pill in enumerate((p_dark, p_mid, p_light)):
            sheet.alpha_composite(cur, (col_i * cw + 12, y))
            sheet.alpha_composite(pill, (col_i * cw + 12 + ox, y))
    sheet.save(out_path)


def _pil_to_premul_bgra(img: Image.Image) -> bytes:
    raw = img.convert("RGBA").tobytes()
    buf = bytearray(len(raw))
    for i in range(0, len(raw), 4):
        r, g, b, a = raw[i], raw[i + 1], raw[i + 2], raw[i + 3]
        if a == 255:
            buf[i], buf[i + 1], buf[i + 2], buf[i + 3] = b, g, r, 255
        elif a:
            buf[i] = (b * a + 127) // 255
            buf[i + 1] = (g * a + 127) // 255
            buf[i + 2] = (r * a + 127) // 255
            buf[i + 3] = a
    return bytes(buf)


def _get_cursor_info() -> tuple[int, int, int]:
    """Return (screen_x, screen_y, hCursor_int) for whichever cursor icon is currently active."""
    class _PT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    class _CI(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_ulong), ("flags", ctypes.c_ulong), ("hCursor", ctypes.c_void_p), ("pt", _PT)]

    u = ctypes.windll.user32
    ci = _CI()
    ci.cbSize = ctypes.sizeof(_CI)
    if u.GetCursorInfo(ctypes.byref(ci)) and ci.flags != 0:
        return int(ci.pt.x), int(ci.pt.y), int(ci.hCursor or 0)
    pt = _PT()
    if u.GetCursorPos(ctypes.byref(pt)):
        return int(pt.x), int(pt.y), 0
    return 400, 400, 0


def _compute_cursor_anchor_from_bounds(
    min_x: int,
    min_y: int,
    max_x: int,
    max_y: int,
    hot_x: int,
    hot_y: int,
    upper_max_x: int | None = None,
) -> tuple[int, int, int]:
    """Return (rel_right, rel_left, rel_anchor_y) relative to the cursor hotspot.

    - rel_right: pixels right of hotspot where the whisper should start (never overlaps)
    - rel_left:  pixels left of hotspot where a flipped-left whisper should end
    - rel_anchor_y: vertical center point relative to hotspot to align the whisper mid-line
    """
    h = max(1, max_y - min_y + 1)
    # Use upper-right edge only when it's strictly narrower than lower tail (clean arrow fit)
    # while never overlapping wide cursors like HELP/HAND/WAIT/CROSS.
    right_edge = max_x
    if upper_max_x is not None and hot_y <= 3 and upper_max_x >= hot_x + 5 and upper_max_x < max_x:
        # Leave comfortable room for curved comet wing / arrow tip without hugging the diagonal
        right_edge = min(max_x, max(upper_max_x + 1, int(round(hot_x + (max_x - hot_x) * 0.72))))
    rel_right = max(2, right_edge - hot_x)
    rel_left = max(1, hot_x - min_x)
    if hot_y <= 3 and h >= 14:
        # Top-anchored pointer (arrow, comet, hand, help): align near upper-middle shoulder
        anchor_y = min_y + h * 0.34
    else:
        # Center-anchored cursor (I-beam, crosshair, wait, resize): align dead center
        anchor_y = (min_y + max_y) * 0.5
    rel_anchor_y = int(round(anchor_y - hot_y))
    return rel_right, rel_left, rel_anchor_y


def _measure_hcursor_anchor(hcursor: int) -> tuple[int, int, int] | None:
    """Measure real visible bounding box & hotspot of ANY Win32 cursor (color, legacy, or mono)."""
    if os.name != "nt" or not hcursor:
        return None
    u = ctypes.windll.user32
    g = ctypes.windll.gdi32
    VP = ctypes.c_void_p
    u.GetIconInfo.argtypes = [VP, VP]
    u.GetDC.argtypes = [VP]
    u.GetDC.restype = VP
    u.ReleaseDC.argtypes = [VP, VP]
    g.GetObjectW.argtypes = [VP, ctypes.c_int, VP]
    g.GetDIBits.argtypes = [VP, VP, ctypes.c_uint, ctypes.c_uint, VP, VP, ctypes.c_uint]
    g.DeleteObject.argtypes = [VP]

    class _II(ctypes.Structure):
        _fields_ = [
            ("fIcon", ctypes.c_int), ("xHot", ctypes.c_ulong), ("yHot", ctypes.c_ulong),
            ("hbmMask", VP), ("hbmColor", VP),
        ]

    class _BM(ctypes.Structure):
        _fields_ = [
            ("bmType", ctypes.c_long), ("bmWidth", ctypes.c_long), ("bmHeight", ctypes.c_long),
            ("bmWidthBytes", ctypes.c_long), ("bmPlanes", ctypes.c_ushort),
            ("bmBitsPixel", ctypes.c_ushort), ("bmBits", VP),
        ]

    class _BMI(ctypes.Structure):
        _fields_ = [
            ("biSize", ctypes.c_ulong), ("biWidth", ctypes.c_long), ("biHeight", ctypes.c_long),
            ("biPlanes", ctypes.c_ushort), ("biBitCount", ctypes.c_ushort),
            ("biCompression", ctypes.c_ulong), ("biSizeImage", ctypes.c_ulong),
            ("biXPelsPerMeter", ctypes.c_long), ("biYPelsPerMeter", ctypes.c_long),
            ("biClrUsed", ctypes.c_ulong), ("biClrImportant", ctypes.c_ulong),
        ]

    ii = _II()
    if not u.GetIconInfo(VP(hcursor), ctypes.byref(ii)):
        return None
    try:
        sdc = u.GetDC(None)
        if not sdc:
            return None
        try:
            hot_x, hot_y = int(ii.xHot), int(ii.yHot)
            min_x = min_y = 99999
            max_x = max_y = -1
            pts_y: list[tuple[int, int]] = []

            if ii.hbmColor:
                bm = _BM()
                if g.GetObjectW(ii.hbmColor, ctypes.sizeof(_BM), ctypes.byref(bm)):
                    w, h = int(bm.bmWidth), int(abs(bm.bmHeight))
                    if 1 <= w <= 256 and 1 <= h <= 256:
                        buf = ctypes.create_string_buffer(w * h * 4)
                        bmi = _BMI(ctypes.sizeof(_BMI), w, -h, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
                        if g.GetDIBits(sdc, ii.hbmColor, 0, h, buf, ctypes.byref(bmi), 0):
                            raw = buf.raw
                            for y in range(h):
                                row_off = y * w * 4
                                for x in range(w):
                                    if raw[row_off + x * 4 + 3] > 28:
                                        if x < min_x: min_x = x
                                        if x > max_x: max_x = x
                                        if y < min_y: min_y = y
                                        if y > max_y: max_y = y
                                        pts_y.append((x, y))

            # Fallback for monochrome cursors (e.g. I-Beam, Crosshair) OR legacy 0-alpha color cursors
            if max_x < 0 and ii.hbmMask:
                bm = _BM()
                if g.GetObjectW(ii.hbmMask, ctypes.sizeof(_BM), ctypes.byref(bm)):
                    w, h_full = int(bm.bmWidth), int(abs(bm.bmHeight))
                    is_mono = not bool(ii.hbmColor)
                    h = (h_full // 2) if is_mono and h_full >= 2 else h_full
                    if 1 <= w <= 256 and 1 <= h <= 256 and h_full <= 512:
                        buf = ctypes.create_string_buffer(w * h_full * 4)
                        bmi = _BMI(ctypes.sizeof(_BMI), w, -h_full, 1, 32, 0, w * h_full * 4, 0, 0, 0, 0)
                        if g.GetDIBits(sdc, ii.hbmMask, 0, h_full, buf, ctypes.byref(bmi), 0):
                            raw = buf.raw
                            for y in range(h):
                                row_off = y * w * 4
                                xor_off = (y + h) * w * 4 if is_mono else -1
                                for x in range(w):
                                    and_b = raw[row_off + x * 4]
                                    xor_b = raw[xor_off + x * 4] if xor_off >= 0 else 0
                                    if and_b == 0 or xor_b != 0:
                                        if x < min_x: min_x = x
                                        if x > max_x: max_x = x
                                        if y < min_y: min_y = y
                                        if y > max_y: max_y = y
                                        pts_y.append((x, y))

            if max_x < 0:
                return None
            # Find right-most visible pixel in the upper band (helps hug arrow/comet shoulder)
            band_lim = min_y + max(4, int((max_y - min_y + 1) * 0.48))
            upper_xs = [px for px, py in pts_y if py <= band_lim]
            upper_max_x = max(upper_xs) if upper_xs else None
            return _compute_cursor_anchor_from_bounds(min_x, min_y, max_x, max_y, hot_x, hot_y, upper_max_x)
        finally:
            u.ReleaseDC(None, sdc)
    except Exception:
        return None
    finally:
        if ii.hbmMask:
            g.DeleteObject(ii.hbmMask)
        if ii.hbmColor:
            g.DeleteObject(ii.hbmColor)


def _get_monitor_rect_at(x: int, y: int) -> tuple[int, int, int, int]:
    """Return (left, top, right, bottom) of the monitor containing (x, y)."""
    if os.name != "nt":
        return 0, 0, 1920, 1080
    try:
        class _PT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _RECT(ctypes.Structure):
            _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long), ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

        class _MI(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_ulong), ("rcMonitor", _RECT), ("rcWork", _RECT), ("dwFlags", ctypes.c_ulong)]

        u = ctypes.windll.user32
        u.MonitorFromPoint.argtypes = [_PT, ctypes.c_ulong]
        u.MonitorFromPoint.restype = ctypes.c_void_p
        u.GetMonitorInfoW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_MI)]
        hmon = u.MonitorFromPoint(_PT(int(x), int(y)), 2)
        if hmon:
            mi = _MI()
            mi.cbSize = ctypes.sizeof(_MI)
            if u.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                r = mi.rcMonitor
                return int(r.left), int(r.top), int(r.right), int(r.bottom)
    except Exception:
        pass
    u = ctypes.windll.user32
    return 0, 0, int(u.GetSystemMetrics(0) or 1920), int(u.GetSystemMetrics(1) or 1080)


def _sample_bg_style(x: int, y: int, width_px: int, flipped_left: bool) -> tuple[bool, bool]:
    """Sample behind the whisper text area -> (on_light_bg, needs_drop_shadow)."""
    if os.name != "nt":
        return False, True
    try:
        u = ctypes.windll.user32
        g = ctypes.windll.gdi32
        u.GetDC.argtypes = [ctypes.c_void_p]
        u.GetDC.restype = ctypes.c_void_p
        u.ReleaseDC.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        g.GetPixel.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
        g.GetPixel.restype = ctypes.c_ulong
        sdc = u.GetDC(None)
        if not sdc:
            return False, True
        xs = (x - width_px // 4, x - width_px // 2, x - (width_px * 3) // 4) if flipped_left else (x + 18, x + width_px // 2, x + max(30, width_px - 18))
        lums: list[float] = []
        for sx in xs:
            color = g.GetPixel(sdc, int(sx), int(y))
            if color != 0xFFFFFFFF:
                r = color & 0xFF
                gr = (color >> 8) & 0xFF
                b = (color >> 16) & 0xFF
                lums.append(0.2126 * r + 0.7152 * gr + 0.0722 * b)
        u.ReleaseDC(None, sdc)
        if not lums:
            return False, True
        avg = sum(lums) / len(lums)
        on_light = avg >= 145.0
        # Pure black/very dark doesn't need heavy shadow, pure white needs zero shadow, mid/noisy tones benefit most!
        needs_shadow = (28.0 <= avg < 228.0) if not on_light else (avg < 210.0)
        return on_light, needs_shadow
    except Exception:
        return False, True


class CursorWhisper:
    """Thread-safe zero-lag attached cursor thought + response whisper (~120 Hz SetWindowPos)."""

    def __init__(
        self,
        is_enabled: Callable[[], bool] | None = None,
        get_style: Callable[[], str] | None = None,
    ) -> None:
        self._is_enabled = is_enabled or (lambda: True)
        self._get_style = get_style or (lambda: "chip")
        self._queue: queue.Queue[WhisperMsg | None] = queue.Queue()
        self._started = False
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if os.name != "nt" or self._started:
            return self._started
        self._started = True
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True, name="cursor-me-whisper")
        self._thread.start()
        return True

    def show(
        self,
        text: str,
        glyph: str = GLYPH_WARN,
        duration_s: float = 3.6,
        force: bool = False,
        instant: bool = False,
    ) -> None:
        if not self._running:
            return
        if not force and not self._is_enabled():
            return
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        self._queue.put(WhisperMsg(text=text[:32], glyph=glyph, duration_s=duration_s, instant=instant))

    def stop(self) -> None:
        self._running = False
        if self._started:
            self._queue.put(None)

    def _run(self) -> None:
        u = ctypes.windll.user32
        g = ctypes.windll.gdi32
        k = ctypes.windll.kernel32
        VP = ctypes.c_void_p

        k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
        k.GetModuleHandleW.restype = VP
        u.DefWindowProcW.argtypes = [VP, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        u.DefWindowProcW.restype = ctypes.c_ssize_t
        u.RegisterClassW.restype = ctypes.c_ushort
        u.CreateWindowExW.argtypes = [
            ctypes.c_ulong, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            VP, VP, VP, VP,
        ]
        u.CreateWindowExW.restype = VP
        u.GetDC.argtypes = [VP]
        u.GetDC.restype = VP
        u.ReleaseDC.argtypes = [VP, VP]
        u.ShowWindow.argtypes = [VP, ctypes.c_int]
        u.SetWindowPos.argtypes = [VP, VP, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u.UpdateLayeredWindow.argtypes = [VP, VP, VP, VP, VP, VP, ctypes.c_ulong, VP, ctypes.c_ulong]
        u.DestroyWindow.argtypes = [VP]
        g.CreateCompatibleDC.argtypes = [VP]
        g.CreateCompatibleDC.restype = VP
        g.CreateDIBSection.argtypes = [VP, VP, ctypes.c_uint, VP, VP, ctypes.c_ulong]
        g.CreateDIBSection.restype = VP
        g.SelectObject.argtypes = [VP, VP]
        g.SelectObject.restype = VP
        g.DeleteObject.argtypes = [VP]
        g.DeleteDC.argtypes = [VP]

        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, VP, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)
        wndproc = WNDPROC(lambda hw, m, wp, lp: u.DefWindowProcW(hw, m, wp, lp))

        class _WC(ctypes.Structure):
            _fields_ = [
                ("style", ctypes.c_uint), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", VP), ("hIcon", VP),
                ("hCursor", VP), ("hbrBackground", VP), ("lpszMenuName", ctypes.c_wchar_p),
                ("lpszClassName", ctypes.c_wchar_p),
            ]

        class _BMI(ctypes.Structure):
            _fields_ = [
                ("biSize", ctypes.c_ulong), ("biWidth", ctypes.c_long), ("biHeight", ctypes.c_long),
                ("biPlanes", ctypes.c_ushort), ("biBitCount", ctypes.c_ushort),
                ("biCompression", ctypes.c_ulong), ("biSizeImage", ctypes.c_ulong),
                ("biXPelsPerMeter", ctypes.c_long), ("biYPelsPerMeter", ctypes.c_long),
                ("biClrUsed", ctypes.c_ulong), ("biClrImportant", ctypes.c_ulong),
            ]

        class _PT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _SZ(ctypes.Structure):
            _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]

        class _BF(ctypes.Structure):
            _fields_ = [
                ("BlendOp", ctypes.c_ubyte), ("BlendFlags", ctypes.c_ubyte),
                ("SourceConstantAlpha", ctypes.c_ubyte), ("AlphaFormat", ctypes.c_ubyte),
            ]

        cname = f"CursorMeThoughtWhisper_{id(self)}"
        hinst = k.GetModuleHandleW(None)
        wc = _WC()
        wc.lpfnWndProc = wndproc
        wc.hInstance = hinst
        wc.lpszClassName = cname
        if not u.RegisterClassW(ctypes.byref(wc)):
            self._running = False
            return

        ex_style = 0x00080000 | 0x00000020 | 0x00000008 | 0x00000080 | 0x08000000
        hwnd = u.CreateWindowExW(ex_style, cname, "DV Whisper", 0x80000000, 0, 0, 10, 10, None, None, hinst, None)
        if not hwnd:
            self._running = False
            return

        HWND_TOPMOST = ctypes.c_void_p(-1)
        SWP_MOVE_ONLY = 0x0001 | 0x0004 | 0x0010  # NOSIZE | NOZORDER | NOACTIVATE
        SWP_SHOW_TOP = 0x0001 | 0x0002 | 0x0010   # NOSIZE | NOMOVE | NOACTIVATE

        mem_dc = 0
        dib = 0
        old_bmp = 0
        cur_w, cur_h = 0, 0
        visible = False
        timer_hi = False
        phase = "idle"  # idle | think | in | hold | out
        alpha = 0
        last_alpha = -1
        last_x, last_y = -99999, -99999
        bitmap_dirty = False
        hold_until = 0.0
        think_t0 = 0.0
        in_t0 = 0.0
        think_step = 0
        active_msg: WhisperMsg | None = None
        active_light = False
        active_shadow = True
        active_flipped = False
        pill_cache: dict[tuple[bool, float], Image.Image] = {}
        think_cache: dict[tuple[int, bool, float], Image.Image] = {}
        anchor_cache: dict[int, tuple[int, int, int]] = {}
        last_anchor: tuple[int, int, int] = (14, 2, 6)
        last_measured_ts = 0.0

        def _anchor_for(hcur: int, sc: float) -> tuple[int, int, int]:
            nonlocal last_anchor, last_measured_ts
            if not hcur:
                return (max(last_anchor[0], int(round(11 * sc))), last_anchor[1], last_anchor[2])
            cached = anchor_cache.get(hcur)
            if cached is not None:
                last_anchor = cached
                return cached
            # Guard against re-measuring animated cursor frames faster than ~16 Hz
            now_m = time.perf_counter()
            if (now_m - last_measured_ts) < 0.06 and anchor_cache:
                return last_anchor
            last_measured_ts = now_m
            measured = _measure_hcursor_anchor(hcur)
            if measured is not None:
                if len(anchor_cache) >= 128:
                    anchor_cache.clear()
                anchor_cache[hcur] = measured
                last_anchor = measured
            return last_anchor

        def _free_bmp() -> None:
            nonlocal mem_dc, dib, old_bmp
            if mem_dc and old_bmp:
                g.SelectObject(mem_dc, old_bmp)
                old_bmp = 0
            if dib:
                g.DeleteObject(dib)
                dib = 0
            if mem_dc:
                g.DeleteDC(mem_dc)
                mem_dc = 0

        def _upload_img(img: Image.Image) -> None:
            nonlocal mem_dc, dib, old_bmp, cur_w, cur_h, bitmap_dirty
            _free_bmp()
            cur_w, cur_h = img.size
            sdc = u.GetDC(None)
            mem_dc = g.CreateCompatibleDC(sdc)
            bmi = _BMI(ctypes.sizeof(_BMI), cur_w, -cur_h, 1, 32, 0, cur_w * cur_h * 4, 0, 0, 0, 0)
            bits = VP()
            dib = g.CreateDIBSection(sdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
            if dib and bits.value:
                bgra = _pil_to_premul_bgra(img)
                ctypes.memmove(bits.value, bgra, len(bgra))
                old_bmp = g.SelectObject(mem_dc, dib)
            u.ReleaseDC(None, sdc)
            bitmap_dirty = True

        def _sync_window(a: int, x: int, y: int) -> None:
            nonlocal visible, last_alpha, last_x, last_y, bitmap_dirty
            if not mem_dc:
                return
            ca = max(0, min(255, int(a)))
            if bitmap_dirty or ca != last_alpha or not visible:
                sdc = u.GetDC(None)
                dst = _PT(x, y)
                sz = _SZ(cur_w, cur_h)
                src = _PT(0, 0)
                bf = _BF(0, 0, ca, 1)
                u.UpdateLayeredWindow(hwnd, sdc, ctypes.byref(dst), ctypes.byref(sz), mem_dc, ctypes.byref(src), 0, ctypes.byref(bf), 2)
                u.ReleaseDC(None, sdc)
                bitmap_dirty = False
                last_alpha = ca
                last_x, last_y = x, y
                if not visible:
                    u.ShowWindow(hwnd, 4)
                    u.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_SHOW_TOP)
                    visible = True
            elif x != last_x or y != last_y:
                # Zero-cost DWM move (no bitmap upload, zero lag!)
                u.SetWindowPos(hwnd, None, x, y, 0, 0, SWP_MOVE_ONLY)
                last_x, last_y = x, y

        def _target_xy(
            cx: int,
            cy: int,
            sc: float,
            img_w: int,
            img_h: int,
            anchor: tuple[int, int, int],
        ) -> tuple[int, int, bool]:
            ml, mt, mr, mb = _get_monitor_rect_at(cx, cy)
            rel_right, rel_left, rel_anchor_y = anchor
            pad_gap = max(2, int(round(3 * sc)))
            off_right = rel_right + pad_gap
            off_left = rel_left + pad_gap
            flipped = (cx + off_right + img_w + 4) > mr
            tx = (cx - off_left - img_w) if flipped else (cx + off_right)
            ty = cy + rel_anchor_y - (img_h // 2)
            tx = max(ml + 4, min(mr - img_w - 4, tx))
            ty = max(mt + 4, min(mb - img_h - 4, ty))
            return tx, ty, flipped

        def _get_pill(msg: WhisperMsg, flipped: bool, sc: float, st: str) -> Image.Image:
            key = (flipped, round(sc, 2), st)
            im = pill_cache.get(key)
            if im is None:
                im = render_whisper_pill(
                    msg.text,
                    msg.glyph,
                    on_light_bg=active_light,
                    scale=sc,
                    flipped_left=flipped,
                    shadow=active_shadow,
                    style=st,
                )
                pill_cache[key] = im
            return im

        def _get_think(step: int, msg: WhisperMsg, flipped: bool, sc: float) -> Image.Image:
            key = (step, flipped, round(sc, 2))
            im = think_cache.get(key)
            if im is None:
                im = render_thinking_dots(
                    step,
                    msg.glyph,
                    on_light_bg=active_light,
                    scale=sc,
                    flipped_left=flipped,
                    shadow=active_shadow,
                )
                think_cache[key] = im
            return im

        try:
            while self._running:
                try:
                    msg = self._queue.get_nowait()
                    if msg is None:
                        break
                    active_msg = msg
                    active_style = str(self._get_style() or "chip").strip().lower()
                    if active_style not in VALID_WHISPER_STYLES:
                        active_style = "chip"
                    pill_cache.clear()
                    think_cache.clear()
                    cx, cy, hcur = _get_cursor_info()
                    sc = get_dpi_scale(cx, cy)
                    anchor = _anchor_for(hcur, sc)
                    ml, mt, mr, mb = _get_monitor_rect_at(cx, cy)
                    est_w = int(round((96 + len(msg.text) * 7.2) * sc))
                    active_flipped = (cx + anchor[0] + max(2, int(round(3 * sc))) + est_w + 4) > mr
                    active_light, active_shadow = _sample_bg_style(
                        max(ml, min(mr - 1, cx)),
                        max(mt, min(mb - 1, cy + anchor[2])),
                        est_w,
                        active_flipped,
                    )
                    if not timer_hi:
                        _set_timer_res(True)
                        timer_hi = True
                    if msg.instant:
                        pill = _get_pill(msg, active_flipped, sc, active_style)
                        _, _, want_flip = _target_xy(cx, cy, sc, pill.width, pill.height, anchor)
                        if want_flip != active_flipped:
                            active_flipped = want_flip
                            pill = _get_pill(msg, active_flipped, sc, active_style)
                        _upload_img(pill)
                        tx, ty, _ = _target_xy(cx, cy, sc, cur_w, cur_h, anchor)
                        alpha = 255
                        phase = "hold"
                        hold_until = time.perf_counter() + msg.duration_s
                    else:
                        dot_img = _get_think(1, msg, active_flipped, sc)
                        _upload_img(dot_img)
                        tx, ty, want_flip = _target_xy(cx, cy, sc, cur_w, cur_h, anchor)
                        if want_flip != active_flipped:
                            active_flipped = want_flip
                            _upload_img(_get_think(1, msg, active_flipped, sc))
                            tx, ty, _ = _target_xy(cx, cy, sc, cur_w, cur_h, anchor)
                        think_t0 = time.perf_counter()
                        think_step = 1
                        alpha = 240
                        phase = "think"
                    _sync_window(alpha, tx, ty)
                except queue.Empty:
                    pass

                if phase != "idle" and active_msg is not None:
                    cx, cy, hcur = _get_cursor_info()
                    sc = get_dpi_scale(cx, cy)
                    anchor = _anchor_for(hcur, sc)
                    now_p = time.perf_counter()

                    if phase == "think":
                        elapsed = now_p - think_t0
                        want_step = 1 if elapsed < 0.055 else 2 if elapsed < 0.11 else 3
                        if want_step != think_step:
                            think_step = want_step
                            _upload_img(_get_think(think_step, active_msg, active_flipped, sc))
                        if elapsed >= 0.165:
                            pill = _get_pill(active_msg, active_flipped, sc, active_style)
                            _, _, want_flip = _target_xy(cx, cy, sc, pill.width, pill.height, anchor)
                            if want_flip != active_flipped:
                                active_flipped = want_flip
                                pill = _get_pill(active_msg, active_flipped, sc, active_style)
                            _upload_img(pill)
                            alpha = 72
                            phase = "in"
                            in_t0 = now_p
                            hold_until = now_p + active_msg.duration_s
                    elif phase == "in":
                        t_in = min(1.0, (now_p - in_t0) / 0.12)
                        e_in = 1.0 - (1.0 - t_in) ** 3
                        alpha = int(round(72 + 183 * e_in))
                        if t_in >= 1.0:
                            alpha = 255
                            phase = "hold"
                    elif phase == "hold":
                        if now_p >= hold_until:
                            phase = "out"
                    elif phase == "out":
                        alpha = max(0, alpha - 20)
                        if alpha <= 0:
                            u.ShowWindow(hwnd, 0)
                            visible = False
                            phase = "idle"
                            last_alpha = -1
                            last_x, last_y = -99999, -99999
                            if timer_hi:
                                _set_timer_res(False)
                                timer_hi = False
                            continue

                    tx, ty, want_flip = _target_xy(cx, cy, sc, cur_w, cur_h, anchor)
                    if phase == "in":
                        # Gentle 5px eased reveal settle right out from the cursor wing
                        t_in = min(1.0, (now_p - in_t0) / 0.12)
                        nudge = int(round((1.0 - (1.0 - t_in) ** 3) * 0.0 + (1.0 - t_in) ** 3 * 5.0 * sc))
                        tx = tx + nudge if active_flipped else tx - nudge
                    if want_flip != active_flipped:
                        active_flipped = want_flip
                        if phase == "think":
                            _upload_img(_get_think(think_step, active_msg, active_flipped, sc))
                        else:
                            _upload_img(_get_pill(active_msg, active_flipped, sc, active_style))
                        tx, ty, _ = _target_xy(cx, cy, sc, cur_w, cur_h, anchor)

                    _sync_window(alpha, tx, ty)
                    time.sleep(0.008)  # ~120 Hz lock-tight cursor tracking
                else:
                    time.sleep(0.04)
        finally:
            if timer_hi:
                _set_timer_res(False)
            if visible:
                u.ShowWindow(hwnd, 0)
            _free_bmp()
            u.DestroyWindow(hwnd)
            self._running = False
