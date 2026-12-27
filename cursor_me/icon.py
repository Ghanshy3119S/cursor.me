"""Procedural animated icon engine for cursor.me — Transparent Orbit Comet Cursor.

Copyright (c) 2026 ghanshyamnishad.me. All rights reserved.

Design:
- Pure cursor silhouette ONLY on a 100% transparent background (no squircle,
  no outer box, no concentric rings) — identical in EXE, shortcuts, taskbar,
  dashboard header, and Windows notification tray.
- Matte carbon chevron body with subtle specular spine, tight drop shadow for
  light & dark taskbar contrast, crisp closed silver hairline contour,
  separate alpha-composited iridescent comet trail, and pinpoint apex star.
- State-reactive palettes:
    CHILL          : sky + iris + emerald (calm watch)
    SUS            : amber + warm champagne + orange
    SPICY / MAX    : rose + crimson pulse
    CRAWLING       : electric cyan + indigo scan
    HEALING        : bright emerald surge
"""

from __future__ import annotations

import math

from PIL import Image, ImageDraw, ImageFilter

from .models import ThreatLevel

STATE_CHILL = ThreatLevel.CHILL.value
STATE_SUS = ThreatLevel.SUS.value
STATE_SPICY = ThreatLevel.SPICY.value
STATE_MAX = ThreatLevel.MAXIMUM_EFFORT.value
STATE_CRAWLING = "CRAWLING"
STATE_HEALING = "HEALING"

_ANIMATION_SPECS: dict[str, tuple[int, float]] = {
    STATE_CHILL:    (12, 0.22),
    STATE_SUS:      (10, 0.16),
    STATE_SPICY:    (8,  0.12),
    STATE_MAX:      (8,  0.09),
    STATE_CRAWLING: (10, 0.11),
    STATE_HEALING:  (10, 0.12),
}

_STATE_PALETTES: dict[str, tuple[tuple[int, int, int], tuple[int, int, int], tuple[int, int, int]]] = {
    STATE_CHILL:    ((56, 189, 248),  (226, 217, 255), (52, 211, 153)),
    STATE_SUS:      ((245, 197, 24),  (253, 230, 138), (251, 146, 60)),
    STATE_SPICY:    ((251, 113, 133), (253, 164, 175), (244, 63, 94)),
    STATE_MAX:      ((244, 63, 94),   (255, 228, 230), (251, 113, 133)),
    STATE_CRAWLING: ((56, 189, 248),  (165, 243, 252), (129, 140, 248)),
    STATE_HEALING:  ((52, 211, 153),  (167, 243, 208), (56, 189, 248)),
}

_FRAME_CACHE: dict[tuple[str, int, int], Image.Image] = {}


def _normalize_state(state: ThreatLevel | str) -> str:
    val = state.value if isinstance(state, ThreatLevel) else str(state)
    return val if val in _ANIMATION_SPECS else STATE_CHILL


def get_animation_spec(state: ThreatLevel | str) -> tuple[int, float]:
    return _ANIMATION_SPECS[_normalize_state(state)]


def _quad(
    p0: tuple[float, float],
    p1: tuple[float, float],
    p2: tuple[float, float],
    steps: int = 10,
) -> list[tuple[float, float]]:
    out: list[tuple[float, float]] = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1.0 - t
        out.append((
            mt * mt * p0[0] + 2 * mt * t * p1[0] + t * t * p2[0],
            mt * mt * p0[1] + 2 * mt * t * p1[1] + t * t * p2[1],
        ))
    return out


def _lerp(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(round(c1[0] + (c2[0] - c1[0]) * t)),
        int(round(c1[1] + (c2[1] - c1[1]) * t)),
        int(round(c1[2] + (c2[2] - c1[2]) * t)),
    )


def _sample_pal(colors: tuple[tuple[int, int, int], ...], u: float) -> tuple[int, int, int]:
    u = u % 1.0
    n = len(colors)
    pos = u * n
    i = int(pos) % n
    return _lerp(colors[i], colors[(i + 1) % n], pos - int(pos))


def _chevron_points(cx: float, cy: float, sc: float) -> list[tuple[float, float]]:
    def P(x: float, y: float) -> tuple[float, float]:
        return (cx + (x - 8.2) * sc, cy + (y - 10.6) * sc)

    pts: list[tuple[float, float]] = [P(1.4, 0.8), P(1.4, 21.0)]
    pts.extend(_quad(P(1.4, 21.0), P(1.5, 22.3), P(2.8, 21.4), 10))
    pts.append(P(7.1, 17.6))
    pts.extend(_quad(P(7.1, 17.6), P(8.0, 16.9), P(9.2, 17.0), 10))
    pts.append(P(15.6, 17.3))
    pts.extend(_quad(P(15.6, 17.3), P(17.2, 17.3), P(16.1, 16.0), 10))
    pts.append(P(2.4, 0.6))
    pts.extend(_quad(P(2.4, 0.6), P(1.4, -0.3), P(1.4, 0.8), 10))
    return pts


def _draw_comet_arc(
    layer: Image.Image,
    pts: list[tuple[float, float]],
    start: float,
    span: float,
    colors: tuple[tuple[int, int, int], ...],
    width: int,
    head_r: int,
) -> None:
    closed = pts + [pts[0]]
    lens = [math.hypot(closed[i + 1][0] - closed[i][0], closed[i + 1][1] - closed[i][1]) for i in range(len(pts))]
    total = sum(lens)
    if total <= 0:
        return

    def _at(dist: float) -> tuple[float, float]:
        d = dist % total
        acc = 0.0
        for i, sl in enumerate(lens):
            if d <= acc + sl or i == len(lens) - 1:
                t = (d - acc) / max(sl, 1e-6)
                return (
                    closed[i][0] + (closed[i + 1][0] - closed[i][0]) * t,
                    closed[i][1] + (closed[i + 1][1] - closed[i][1]) * t,
                )
            acc += sl
        return closed[0]

    steps = 72
    arc = [_at((start + span * (i / (steps - 1))) * total) for i in range(steps)]
    gd = ImageDraw.Draw(layer)
    for i in range(steps - 1):
        u = i / (steps - 2)
        c = _sample_pal(colors, u)
        gd.line([arc[i], arc[i + 1]], fill=(*c, int(255 * (u ** 1.1))), width=width)
    hx, hy = arc[-1]
    gd.ellipse((hx - head_r, hy - head_r, hx + head_r, hy + head_r), fill=(255, 255, 255, 255))


def _render_frame_uncached(state_key: str, phase: float, size: int) -> Image.Image:
    ss = 4 if size >= 48 else 8
    sw = size * ss
    pal = _STATE_PALETTES.get(state_key, _STATE_PALETTES[STATE_CHILL])
    c0, c1, c2 = pal

    # Transparent full-bleed canvas — cursor chevron fills icon cleanly with safe
    # headroom for the apex star glint & subtle edge bloom.
    out = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    pts = _chevron_points(sw * 0.495, sw * 0.525, sw * 0.0395)

    # Chevron mask
    cm = Image.new("L", (sw, sw), 0)
    ImageDraw.Draw(cm).polygon(pts, fill=255)

    # Subtle tight dark drop shadow (keeps cursor sharp on light taskbars / Explorer)
    sh_blur = sw * (0.022 if size >= 32 else 0.018)
    csh = cm.filter(ImageFilter.GaussianBlur(radius=sh_blur)).point(lambda v: int(v * 0.48))
    cshi = Image.new("RGBA", (sw, sw), (0, 0, 0, 255))
    cshi.putalpha(csh)
    out.alpha_composite(cshi, (int(sw * 0.010), int(sw * 0.020)))

    # Tight iridescent rim glow hugging only the cursor edge (no background blob)
    glow_rim = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    _draw_comet_arc(
        glow_rim,
        pts,
        0.52 + phase,
        0.50,
        pal,
        max(4, int(sw * (0.042 if size <= 32 else 0.034))),
        max(2, int(sw * 0.020)),
    )
    glow_rim = glow_rim.filter(ImageFilter.GaussianBlur(radius=sw * (0.018 if size <= 32 else 0.022)))
    out = Image.alpha_composite(out, glow_rim)

    # Matte carbon chevron body + subtle specular spine
    cbody = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    cbd = ImageDraw.Draw(cbody)
    y_top = int(sw * 0.06)
    y_bot = int(sw * 0.96)
    for y in range(y_top, y_bot):
        t = (y - y_top) / max(1, y_bot - y_top)
        cbd.line([(0, y), (sw, y)], fill=(*_lerp((42, 46, 62), (9, 11, 16), t), 255))
    cbd.line([pts[0], (sw * 0.485, sw * 0.72)], fill=(255, 255, 255, 46), width=max(2, int(sw * 0.012)))
    cc = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    cc.paste(cbody, (0, 0), cm)
    out = Image.alpha_composite(out, cc)

    # Seamless CLOSED silver hairline border (unbroken!)
    edge_c = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    ed = ImageDraw.Draw(edge_c)
    closed_pts = pts + [pts[0], pts[1]]
    if size <= 16:
        rim_w = max(4, int(sw * 0.038))
        comet_w = max(4, int(sw * 0.042))
    elif size <= 24:
        rim_w = max(4, int(sw * 0.032))
        comet_w = max(4, int(sw * 0.036))
    elif size <= 32:
        rim_w = max(4, int(sw * 0.028))
        comet_w = max(4, int(sw * 0.032))
    else:
        rim_w = max(4, int(sw * 0.022))
        comet_w = max(4, int(sw * 0.029))
    ed.line(closed_pts, fill=(241, 245, 249, 232), width=rim_w, joint="curve")

    # Separate layer so comet tail alpha-composites instead of erasing silver border
    comet_c = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    _draw_comet_arc(comet_c, pts, 0.55 + phase, 0.45, pal, comet_w, max(2, int(sw * 0.022)))

    out = Image.alpha_composite(out, edge_c)
    out = Image.alpha_composite(out, comet_c)

    # Crisp pinpoint apex star glint at cursor tip
    tx, ty = pts[0]
    sg = Image.new("RGBA", (sw, sw), (0, 0, 0, 0))
    sgd = ImageDraw.Draw(sg)
    pulse = 1.0 + 0.16 * math.sin(phase * 2.0 * math.pi)
    sr = sw * (0.068 if size <= 32 else 0.058) * pulse
    sgd.ellipse((tx - sr, ty - sr, tx + sr, ty + sr), fill=(*c0, 175))
    sgd.ellipse((tx - sr * 0.48, ty - sr * 0.48, tx + sr * 0.48, ty + sr * 0.48), fill=(255, 255, 255, 255))
    sg = sg.filter(ImageFilter.GaussianBlur(radius=sw * 0.011))
    out = Image.alpha_composite(out, sg)
    core_r = sw * (0.021 if size <= 32 else 0.017)
    ImageDraw.Draw(out).ellipse((tx - core_r, ty - core_r, tx + core_r, ty + core_r), fill=(255, 255, 255, 255))

    return out.resize((size, size), Image.Resampling.LANCZOS)


def render_cursor_me_frame(
    state: ThreatLevel | str = STATE_CHILL,
    frame_idx: int = 0,
    size: int = 64,
) -> Image.Image:
    """Return a single cached animation frame for the given tray state."""
    state_key = _normalize_state(state)
    total, _ = _ANIMATION_SPECS[state_key]
    idx = frame_idx % total
    cache_key = (state_key, idx, size)
    cached = _FRAME_CACHE.get(cache_key)
    if cached is not None:
        return cached.copy()
    phase = idx / max(1, total)
    img = _render_frame_uncached(state_key, phase, size=size)
    _FRAME_CACHE[cache_key] = img
    return img.copy()


def render_animation_frames(
    state: ThreatLevel | str = STATE_CHILL,
    size: int = 64,
) -> list[Image.Image]:
    """Return the full ordered frame list for a given state."""
    state_key = _normalize_state(state)
    total, _ = _ANIMATION_SPECS[state_key]
    return [render_cursor_me_frame(state_key, i, size=size) for i in range(total)]


def render_cursor_me_icon(
    threat: ThreatLevel = ThreatLevel.CHILL,
    size: int = 64,
) -> Image.Image:
    """Return the resting frame icon for a threat level."""
    return render_cursor_me_frame(threat, frame_idx=0, size=size)


def export_app_icon_assets(pkg_dir: str | None = None) -> None:
    """Generate crisp 7-resolution cursor_me.ico + icon-256.png + icon-64.png."""
    from pathlib import Path

    root = Path(pkg_dir) if pkg_dir else Path(__file__).resolve().parent
    web = root / "web_ui"
    sizes = [16, 24, 32, 48, 64, 128, 256]
    imgs = [render_cursor_me_frame(STATE_CHILL, frame_idx=0, size=s) for s in sizes]
    imgs[-1].save(root / "cursor_me.ico", format="ICO", sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
    web.mkdir(parents=True, exist_ok=True)
    imgs[-1].save(web / "cursor_me.ico", format="ICO", sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
    render_cursor_me_frame(STATE_CHILL, frame_idx=0, size=256).save(web / "icon-256.png", format="PNG")
    render_cursor_me_frame(STATE_CHILL, frame_idx=0, size=64).save(web / "icon-64.png", format="PNG")
