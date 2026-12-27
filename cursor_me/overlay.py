"""Crisp per-pixel-alpha comic thought-bubble overlay aligned straight above cursor.me's tray icon."""

from __future__ import annotations

import ctypes
import os
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable

from PIL import Image, ImageDraw, ImageFont

from .config import OVERLAY_DURATION_S
from .icon import STATE_CHILL, STATE_HEALING, STATE_MAX, render_cursor_me_frame

_MOOD_STYLE: dict[str, tuple[tuple[int, int, int], tuple[int, int, int], str]] = {
    # mood -> (border_rgb, title_rgb, icon_state)
    "good": ((245, 197, 24), (245, 197, 24), STATE_CHILL),
    "info": ((88, 166, 255), (88, 166, 255), STATE_CHILL),
    "heal": ((70, 245, 130), (70, 245, 130), STATE_HEALING),
    "creepy": ((255, 36, 56), (255, 72, 88), STATE_MAX),
}

_BUBBLE_W = 392
_BUBBLE_H = 148
_BUBBLE_BOTTOM = 110


@dataclass(frozen=True)
class BubbleMessage:
    title: str
    text: str
    mood: str = "good"        # good | info | heal | creepy
    duration_s: float = OVERLAY_DURATION_S


def _get_work_area() -> tuple[int, int, int, int]:
    """Return (left, top, right, bottom) of the primary desktop minus the taskbar."""
    if os.name == "nt":
        try:
            class _RECT(ctypes.Structure):
                _fields_ = [
                    ("left", ctypes.c_long),
                    ("top", ctypes.c_long),
                    ("right", ctypes.c_long),
                    ("bottom", ctypes.c_long),
                ]

            rect = _RECT()
            if ctypes.windll.user32.SystemParametersInfoW(48, 0, ctypes.byref(rect), 0):
                return int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)
        except Exception:
            pass
    return 0, 0, 1280, 720


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = ("segoeuib.ttf", "arialbd.ttf") if bold else ("segoeui.ttf", "arial.ttf")
    for name in candidates:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _wrap_text(
    draw: ImageDraw.ImageDraw,
    text: str,
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
    max_width_px: int,
    max_lines: int = 3,
) -> list[str]:
    words = (text or "").split()
    if not words:
        return []
    lines: list[str] = []
    current = ""
    for word in words:
        cand = f"{current} {word}".strip()
        bbox = draw.textbbox((0, 0), cand, font=font)
        if (bbox[2] - bbox[0]) <= max_width_px or not current:
            current = cand
        else:
            lines.append(current)
            current = word
            if len(lines) >= max_lines - 1:
                break
    # Append remaining words cleanly on last line if space allows
    if current and len(lines) < max_lines:
        used = sum(len(l.split()) for l in lines)
        rest = " ".join(words[used:])
        while rest and (draw.textbbox((0, 0), rest, font=font)[2] > max_width_px) and len(rest) > 6:
            rest = rest[:-4].rstrip() + "..."
        lines.append(rest)
    return lines


def compute_bubble_geometry(
    work_area: tuple[int, int, int, int],
    anchor_rect: tuple[int, int, int, int] | None,
    bubble_w: int = _BUBBLE_W,
    bubble_h: int = _BUBBLE_H,
) -> tuple[int, int, int]:
    """Compute (window_x, window_y, tail_x_inside_bubble) aiming dots straight at the tray icon."""
    left, top, right, bottom = work_area
    if anchor_rect is not None:
        a_left, a_top, a_right, _ = anchor_rect
        target_cx = (a_left + a_right) // 2
        # Position bubble neatly above the icon (centered-ish, nudged left if near right edge)
        x = target_cx - int(bubble_w * 0.62)
        y = min(bottom - bubble_h - 2, a_top - bubble_h + 2)
    else:
        # Safe fallback above the tray icon zone (NOT over the far-right clock/bell)
        target_cx = right - 260
        x = right - bubble_w - 60
        y = bottom - bubble_h - 4

    x = max(left + 12, min(right - bubble_w - 12, x))
    y = max(top + 12, y)
    tail_x = max(48, min(bubble_w - 48, target_cx - x))
    return int(x), int(y), int(tail_x)


def render_bubble_image(
    title: str,
    text: str,
    mood: str = "good",
    tail_x: int = 230,
    w: int = _BUBBLE_W,
    h: int = _BUBBLE_H,
    transparent_bg: bool = True,
) -> Image.Image:
    """Render a razor-sharp 2x-supersampled RGBA thought bubble with true smooth anti-aliasing."""
    scale = 2
    sw, sh = w * scale, h * scale
    bb = _BUBBLE_BOTTOM * scale
    tx = tail_x * scale
    border_rgb, title_rgb, icon_state = _MOOD_STYLE.get(mood, _MOOD_STYLE["good"])
    border_col = (*border_rgb, 255)
    bg_fill = (18, 18, 24, 255)  # 100% opaque dark card so YouTube/apps never bleed through!

    canvas_bg = (0, 0, 0, 0) if transparent_bg else (28, 28, 34, 255)
    img = Image.new("RGBA", (sw, sh), canvas_bg)

    # Soft dark drop shadow beneath bubble + dots
    shadow = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    sd = ImageDraw.Draw(shadow)
    sd.rounded_rectangle((16, 16, sw - 10, bb + 10), radius=36, fill=(0, 0, 0, 115))
    sd.ellipse((tx - 16, bb + 16, tx + 20, bb + 48), fill=(0, 0, 0, 105))
    sd.ellipse((tx - 5, bb + 50, tx + 19, bb + 72), fill=(0, 0, 0, 95))
    img = Image.alpha_composite(img, shadow)

    # Crisp main rounded bubble body + border
    bubble = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    bd = ImageDraw.Draw(bubble)
    bd.rounded_rectangle((12, 10, sw - 12, bb), radius=36, fill=bg_fill, outline=border_col, width=7)

    # Crisp circular thought-bubble dots aligned directly beneath `tail_x`
    # Larger dot slightly offset toward bubble, smaller dot right above the tray icon!
    bd.ellipse((tx - 18, bb + 12, tx + 18, bb + 44), fill=bg_fill, outline=border_col, width=6)
    bd.ellipse((tx - 9, bb + 48, tx + 13, bb + 70), fill=bg_fill, outline=border_col, width=5)

    img = Image.alpha_composite(img, bubble)

    # Mini cursor.me mask icon inside bubble
    icon = render_cursor_me_frame(icon_state, frame_idx=0, size=112)
    img.alpha_composite(icon, (38, 60))

    # Crisp high-DPI typography
    draw = ImageDraw.Draw(img)
    f_title = _load_font(27, bold=True)
    f_body = _load_font(25, bold=False)
    f_close = _load_font(28, bold=True)

    draw.text((170, 38), title, fill=(*title_rgb, 255), font=f_title)
    draw.text((sw - 54, 34), "×", fill=(139, 148, 158, 255), font=f_close)

    lines = _wrap_text(draw, text, f_body, max_width_px=sw - 216, max_lines=3)
    y = 84
    for line in lines:
        draw.text((170, y), line, fill=(238, 242, 247, 255), font=f_body)
        y += 37

    return img.resize((w, h), Image.Resampling.LANCZOS)


def render_overlay_preview(
    out_path: str,
    title: str = "cursor.me",
    text: str = "YouTube time! Enjoy something awesome, bub. I'll keep the weird packets outside.",
    mood: str = "good",
    tail_x: int = 242,
) -> None:
    """Render a standalone PNG preview of the crisp bubble (for visual verification)."""
    img = render_bubble_image(title=title, text=text, mood=mood, tail_x=tail_x, transparent_bg=False)
    img.save(out_path)


# ---------------------------------------------------------------------------
# True Win32 per-pixel-alpha layered window renderer (zero jagged edges!)
# ---------------------------------------------------------------------------

def _pil_to_premultiplied_bgra(img: Image.Image) -> bytes:
    """Convert RGBA Pillow image to premultiplied BGRA bytes required by UpdateLayeredWindow."""
    rgba = img.convert("RGBA")
    raw = rgba.tobytes()
    buf = bytearray(len(raw))
    for i in range(0, len(raw), 4):
        r, g, b, a = raw[i], raw[i + 1], raw[i + 2], raw[i + 3]
        if a == 255:
            buf[i] = b
            buf[i + 1] = g
            buf[i + 2] = r
            buf[i + 3] = 255
        elif a == 0:
            continue
        else:
            buf[i] = (b * a + 127) // 255
            buf[i + 1] = (g * a + 127) // 255
            buf[i + 2] = (r * a + 127) // 255
            buf[i + 3] = a
    return bytes(buf)


class _Win32BubbleWindow:
    """Minimal borderless WS_EX_LAYERED Win32 window hosting a smooth Pillow RGBA bitmap."""

    def __init__(self) -> None:
        self._user32 = ctypes.windll.user32
        self._gdi32 = ctypes.windll.gdi32
        self._kernel32 = ctypes.windll.kernel32
        self._hwnd = 0
        self._visible = False
        self._current_alpha = 255
        self._current_pos = (0, 0)
        self._current_size = (_BUBBLE_W, _BUBBLE_H)
        self._dismiss_cb: Callable[[], None] | None = None
        self._wndproc_ref = None
        self._class_atom = 0
        self._mem_dc = 0
        self._dib = 0
        self._old_bmp = 0
        self._configure_signatures()

    def _configure_signatures(self) -> None:
        VP = ctypes.c_void_p
        u, g, k = self._user32, self._gdi32, self._kernel32
        k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
        k.GetModuleHandleW.restype = VP
        u.DefWindowProcW.argtypes = [VP, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        u.DefWindowProcW.restype = ctypes.c_ssize_t
        u.LoadCursorW.argtypes = [VP, ctypes.c_wchar_p]
        u.LoadCursorW.restype = VP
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
        u.ReleaseDC.restype = ctypes.c_int
        u.ShowWindow.argtypes = [VP, ctypes.c_int]
        u.ShowWindow.restype = ctypes.c_int
        u.SetWindowPos.argtypes = [VP, VP, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        u.SetWindowPos.restype = ctypes.c_int
        u.DestroyWindow.argtypes = [VP]
        u.DestroyWindow.restype = ctypes.c_int
        u.UpdateLayeredWindow.argtypes = [VP, VP, VP, VP, VP, VP, ctypes.c_ulong, VP, ctypes.c_ulong]
        u.UpdateLayeredWindow.restype = ctypes.c_int
        u.PeekMessageW.argtypes = [VP, VP, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]
        u.PeekMessageW.restype = ctypes.c_int
        u.TranslateMessage.argtypes = [VP]
        u.DispatchMessageW.argtypes = [VP]
        g.CreateCompatibleDC.argtypes = [VP]
        g.CreateCompatibleDC.restype = VP
        g.CreateDIBSection.argtypes = [VP, VP, ctypes.c_uint, VP, VP, ctypes.c_ulong]
        g.CreateDIBSection.restype = VP
        g.SelectObject.argtypes = [VP, VP]
        g.SelectObject.restype = VP
        g.DeleteObject.argtypes = [VP]
        g.DeleteObject.restype = ctypes.c_int
        g.DeleteDC.argtypes = [VP]
        g.DeleteDC.restype = ctypes.c_int

    def create(self, on_click: Callable[[], None]) -> bool:
        self._dismiss_cb = on_click

        WNDPROC = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_size_t,
            ctypes.c_ssize_t,
        )

        # Ensure clean WM_LBUTTONDOWN / WM_RBUTTONDOWN handling for click-to-dismiss
        def _wnd_proc(hwnd, msg, wparam, lparam):
            # WM_LBUTTONDOWN = 0x0201, WM_RBUTTONDOWN = 0x0204
            if msg in (0x0201, 0x0204):
                if self._dismiss_cb:
                    self._dismiss_cb()
                return 0
            return self._user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc_ref = WNDPROC(_wnd_proc)

        class _WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", ctypes.c_uint),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", ctypes.c_void_p),
                ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p),
                ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", ctypes.c_wchar_p),
                ("lpszClassName", ctypes.c_wchar_p),
            ]

        class_name = f"cursor.meBubble_{id(self)}"
        hinst = self._kernel32.GetModuleHandleW(None)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.hCursor = self._user32.LoadCursorW(None, ctypes.c_wchar_p(32649))  # IDC_HAND
        wc.lpszClassName = class_name

        self._class_atom = self._user32.RegisterClassW(ctypes.byref(wc))
        if not self._class_atom:
            return False

        # WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        ex_style = 0x00080000 | 0x00000008 | 0x00000080 | 0x08000000
        # WS_POPUP = 0x80000000
        self._hwnd = self._user32.CreateWindowExW(
            ex_style,
            class_name,
            "cursor.me Bubble",
            0x80000000,
            0, 0, _BUBBLE_W, _BUBBLE_H,
            None, None, hinst, None,
        )
        return bool(self._hwnd)

    def _free_dc(self) -> None:
        if self._mem_dc and self._old_bmp:
            self._gdi32.SelectObject(self._mem_dc, self._old_bmp)
            self._old_bmp = 0
        if self._dib:
            self._gdi32.DeleteObject(self._dib)
            self._dib = 0
        if self._mem_dc:
            self._gdi32.DeleteDC(self._mem_dc)
            self._mem_dc = 0

    def set_image(self, img: Image.Image, x: int, y: int, alpha: int = 255) -> None:
        if not self._hwnd:
            return
        w, h = img.size
        self._current_pos = (int(x), int(y))
        self._current_size = (w, h)
        self._free_dc()

        class _BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ("biSize", ctypes.c_ulong),
                ("biWidth", ctypes.c_long),
                ("biHeight", ctypes.c_long),
                ("biPlanes", ctypes.c_ushort),
                ("biBitCount", ctypes.c_ushort),
                ("biCompression", ctypes.c_ulong),
                ("biSizeImage", ctypes.c_ulong),
                ("biXPelsPerMeter", ctypes.c_long),
                ("biYPelsPerMeter", ctypes.c_long),
                ("biClrUsed", ctypes.c_ulong),
                ("biClrImportant", ctypes.c_ulong),
            ]

        screen_dc = self._user32.GetDC(None)
        self._gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
        self._gdi32.CreateDIBSection.restype = ctypes.c_void_p
        self._mem_dc = self._gdi32.CreateCompatibleDC(screen_dc)

        bmi = _BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = -h  # top-down DIB
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB

        bits_ptr = ctypes.c_void_p()
        self._dib = self._gdi32.CreateDIBSection(
            screen_dc, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0
        )
        if not self._dib or not bits_ptr.value:
            self._user32.ReleaseDC(None, screen_dc)
            self._free_dc()
            return

        bgra = _pil_to_premultiplied_bgra(img)
        ctypes.memmove(bits_ptr.value, bgra, len(bgra))
        self._old_bmp = self._gdi32.SelectObject(self._mem_dc, self._dib)
        self._user32.ReleaseDC(None, screen_dc)
        self.update_alpha(alpha, show=True)

    def update_alpha(self, alpha: int, show: bool = True) -> None:
        if not self._hwnd or not self._mem_dc:
            return
        self._current_alpha = max(0, min(255, int(alpha)))

        class _POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class _SIZE(ctypes.Structure):
            _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]

        class _BLENDFUNCTION(ctypes.Structure):
            _fields_ = [
                ("BlendOp", ctypes.c_ubyte),
                ("BlendFlags", ctypes.c_ubyte),
                ("SourceConstantAlpha", ctypes.c_ubyte),
                ("AlphaFormat", ctypes.c_ubyte),
            ]

        screen_dc = self._user32.GetDC(None)
        dst = _POINT(self._current_pos[0], self._current_pos[1])
        sz = _SIZE(self._current_size[0], self._current_size[1])
        src = _POINT(0, 0)
        bf = _BLENDFUNCTION(0, 0, self._current_alpha, 1)  # AC_SRC_OVER, AC_SRC_ALPHA

        self._user32.UpdateLayeredWindow(
            self._hwnd,
            screen_dc,
            ctypes.byref(dst),
            ctypes.byref(sz),
            self._mem_dc,
            ctypes.byref(src),
            0,
            ctypes.byref(bf),
            2,  # ULW_ALPHA
        )
        self._user32.ReleaseDC(None, screen_dc)
        if show and not self._visible:
            # SW_SHOWNOACTIVATE = 4, HWND_TOPMOST = -1
            self._user32.ShowWindow(self._hwnd, 4)
            self._user32.SetWindowPos(self._hwnd, ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010)
            self._visible = True

    def hide(self) -> None:
        if self._hwnd and self._visible:
            self._user32.ShowWindow(self._hwnd, 0)
            self._visible = False

    def pump_messages(self) -> None:
        class _MSG(ctypes.Structure):
            _fields_ = [
                ("hwnd", ctypes.c_void_p),
                ("message", ctypes.c_uint),
                ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t),
                ("time", ctypes.c_ulong),
                ("pt_x", ctypes.c_long),
                ("pt_y", ctypes.c_long),
            ]

        msg = _MSG()
        while self._user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            self._user32.TranslateMessage(ctypes.byref(msg))
            self._user32.DispatchMessageW(ctypes.byref(msg))

    def destroy(self) -> None:
        self.hide()
        self._free_dc()
        if self._hwnd:
            self._user32.DestroyWindow(self._hwnd)
            self._hwnd = 0


class CursorMeOverlay:
    """Thread-safe floating comic thought bubble with razor-sharp edges & tray-icon targeting."""

    def __init__(
        self,
        is_enabled: Callable[[], bool] | None = None,
        get_anchor_rect: Callable[[], tuple[int, int, int, int] | None] | None = None,
    ) -> None:
        self._is_enabled = is_enabled or (lambda: True)
        self._get_anchor_rect = get_anchor_rect
        self._queue: queue.Queue[BubbleMessage | None] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._started = False
        self._running = False

    def start(self) -> bool:
        if os.name != "nt" or self._started:
            return self._started
        self._started = True
        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="cursor-me-overlay")
        self._thread.start()
        return True

    def show(
        self,
        title: str,
        text: str,
        mood: str = "good",
        duration_s: float | None = None,
        force: bool = False,
    ) -> None:
        if not self._running:
            return
        if not force and not self._is_enabled():
            return
        dur = duration_s if duration_s is not None else (7.5 if mood == "creepy" else OVERLAY_DURATION_S)
        while self._queue.qsize() >= 2:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
        self._queue.put(BubbleMessage(title=title[:32], text=text[:190], mood=mood, duration_s=dur))

    def stop(self) -> None:
        self._running = False
        if self._started:
            self._queue.put(None)

    def _run_loop(self) -> None:
        win = _Win32BubbleWindow()
        dismissed = {"flag": False}

        def _on_click() -> None:
            dismissed["flag"] = True

        try:
            if not win.create(_on_click):
                self._running = False
                return
        except Exception:
            self._running = False
            return

        phase = "idle"  # idle | fade_in | hold | fade_out
        alpha = 0
        hold_until = 0.0

        try:
            while self._running:
                win.pump_messages()

                # Check for a new queued bubble
                try:
                    msg = self._queue.get_nowait()
                    if msg is None:
                        break
                    work = _get_work_area()
                    anchor = self._get_anchor_rect() if self._get_anchor_rect else None
                    x, y, tail_x = compute_bubble_geometry(work, anchor)
                    img = render_bubble_image(msg.title, msg.text, mood=msg.mood, tail_x=tail_x)
                    dismissed["flag"] = False
                    alpha = 20
                    phase = "fade_in"
                    hold_until = time.time() + msg.duration_s
                    win.set_image(img, x, y, alpha=alpha)
                except queue.Empty:
                    pass

                if dismissed["flag"] and phase != "idle":
                    win.hide()
                    phase = "idle"
                    dismissed["flag"] = False
                elif phase == "fade_in":
                    alpha = min(255, alpha + 48)
                    win.update_alpha(alpha, show=True)
                    if alpha >= 255:
                        phase = "hold"
                elif phase == "hold":
                    if time.time() >= hold_until:
                        phase = "fade_out"
                elif phase == "fade_out":
                    alpha = max(0, alpha - 34)
                    if alpha <= 0:
                        win.hide()
                        phase = "idle"
                    else:
                        win.update_alpha(alpha, show=True)

                time.sleep(0.03)
        finally:
            win.destroy()
            self._running = False
