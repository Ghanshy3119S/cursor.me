"""Safe URL tracking-parameter cleaner & HEAD-only short-link X-Ray unmasker.

Strictly defensive:
- `clean_tracking_url()` strips common marketing/tracking query parameters (`utm_*`, `fbclid`,
  `gclid`, `si`, `igshid`, etc.) while leaving real functional query params untouched.
- `unmask_short_url()` follows up to 5 HTTP HEAD redirects WITHOUT downloading response
  bodies, WITHOUT executing JavaScript, and strictly refuses private/loopback/link-local IPs.
"""

from __future__ import annotations

import ctypes
import http.client
import ipaddress
import os
import re
import socket
import ssl
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from .cursor_whisper import GLYPH_OK, GLYPH_TOR, GLYPH_WARN
from .window_watch import classify_window_title

_TRACKING_EXACT = {
    "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "ttclid", "twclid",
    "yclid", "igshid", "igsh", "si", "mc_cid", "mc_eid", "ref_src", "ref_url",
    "spm", "vero_id", "oly_enc_id", "oly_anon_id", "_hsenc", "_hsmi", "mkt_tok",
    "scid", "epik", "s_kwcid", "wickedid", "rb_clickid", "srsltid",
    "pp", "feature", "ab_channel", "kw", "share_id", "ref", "dib", "dib_tag",
    "qid", "crid", "sprefix", "linkcode",
}

_SITE_TRACKING_EXTRA: dict[str, set[str]] = {
    "x.com": {"s", "t"},
    "twitter.com": {"s", "t"},
    "mobile.twitter.com": {"s", "t"},
    "instagram.com": {"igsh", "igshid", "img_index"},
    "open.spotify.com": {"si", "context", "sp_cid", "pt"},
    "reddit.com": {"share_id", "rdt", "correlation_id", "ref_campaign"},
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "v.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "goo.gl", "ow.ly", "buff.ly", "rebrand.ly", "lnkd.in",
    "tiny.cc", "t.ly", "bl.ink", "shrtco.de", "s.id", "clck.ru",
}

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def _is_tracking_param(key: str, host: str = "") -> bool:
    lk = (key or "").strip().lower()
    if lk.startswith(("utm_", "ga_", "pf_rd_", "pd_rd_", "vero_", "_hs")):
        return True
    if lk in _TRACKING_EXACT:
        return True
    dom = (host or "").lower().removeprefix("www.")
    extra = _SITE_TRACKING_EXTRA.get(dom)
    return bool(extra and lk in extra)


def extract_first_url(text: str) -> str:
    raw = (text or "").strip()
    if not raw or len(raw) > 2000:
        return ""
    m = _URL_RE.search(raw)
    return m.group(0).rstrip(").,;\"'") if m else ""


def clean_tracking_url(text: str) -> tuple[str, int]:
    """Strip tracking query parameters from a URL string. Returns (cleaned, removed_count)."""
    raw = (text or "").strip()
    if not raw or len(raw) > 2000 or "\n" in raw or len(raw.split()) > 1:
        return raw, 0
    if not raw.lower().startswith(("http://", "https://")):
        return raw, 0
    try:
        parsed = urlparse(raw)
    except ValueError:
        return raw, 0
    if not parsed.query:
        return raw, 0
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    kept = []
    removed = 0
    for k, v in pairs:
        if _is_tracking_param(k, parsed.hostname or ""):
            removed += 1
        else:
            kept.append((k, v))
    if removed == 0:
        return raw, 0
    new_query = urlencode(kept, doseq=True)
    cleaned = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
    return cleaned, removed


def is_shortener_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower().removeprefix("www.")
        return host in SHORTENER_DOMAINS
    except ValueError:
        return False


def _is_safe_public_host(host: str) -> bool:
    """Block SSRF to loopback, private RFC1918, link-local, or reserved addresses."""
    if not host:
        return False
    low = host.lower().strip(".")
    if low == "localhost" or low.endswith(".local") or low.endswith(".onion"):
        return False
    try:
        ip = ipaddress.ip_address(low)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(low, None, proto=socket.IPPROTO_TCP)
        if not infos:
            return False
        for info in infos:
            addr = info[4][0]
            ip = ipaddress.ip_address(addr)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
        return True
    except OSError:
        return False


def unmask_short_url(
    url: str,
    max_hops: int = 5,
    timeout_s: float = 2.8,
) -> tuple[str, str, str] | None:
    """Follow HEAD-only redirects safely. Returns (final_url, whisper_msg, glyph) or None."""
    cur = (url or "").strip()
    if not cur.lower().startswith(("http://", "https://")):
        return None
    hops = 0
    start_host = (urlparse(cur).hostname or "").lower().removeprefix("www.")
    ctx = ssl.create_default_context()

    for _ in range(max_hops):
        parsed = urlparse(cur)
        host = (parsed.hostname or "").lower()
        if host.endswith(".onion"):
            return cur, "-> .onion · tor blocked", GLYPH_TOR
        if not _is_safe_public_host(host):
            return cur, "-> private host blocked", GLYPH_WARN
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = None
        try:
            if parsed.scheme.lower() == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
            conn.request("HEAD", path, headers={"User-Agent": "CursorMeXRay/1.0", "Connection": "close"})
            resp = conn.getresponse()
            loc = resp.getheader("Location")
            if resp.status in (301, 302, 303, 307, 308) and loc:
                cur = urljoin(cur, loc)
                hops += 1
                continue
            break
        except Exception:
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    if hops == 0:
        return None
    final_host = (urlparse(cur).hostname or "").lower().removeprefix("www.")
    if not final_host or final_host == start_host:
        return None
    sig = classify_window_title(cur)
    if sig and sig.kind == "tor":
        return cur, f"-> {final_host[:18]} · tor!", GLYPH_TOR
    if sig and sig.kind == "bad_site":
        return cur, f"-> {final_host[:16]} · fake!", GLYPH_WARN
    if urlparse(cur).scheme.lower() == "http":
        return cur, f"-> {final_host[:18]} · http", GLYPH_WARN
    return cur, f"-> {final_host[:20]} · ok", GLYPH_OK


def set_clipboard_text(text: str) -> bool:
    """Safely replace Windows clipboard Unicode text (CF_UNICODETEXT)."""
    if os.name != "nt":
        return False
    u = ctypes.windll.user32
    k = ctypes.windll.kernel32
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002
    u.OpenClipboard.argtypes = [ctypes.c_void_p]
    u.EmptyClipboard.restype = ctypes.c_int
    u.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    u.SetClipboardData.restype = ctypes.c_void_p
    u.CloseClipboard.restype = ctypes.c_int
    k.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    k.GlobalAlloc.restype = ctypes.c_void_p
    k.GlobalLock.argtypes = [ctypes.c_void_p]
    k.GlobalLock.restype = ctypes.c_void_p
    k.GlobalUnlock.argtypes = [ctypes.c_void_p]
    k.GlobalFree.argtypes = [ctypes.c_void_p]

    data = (text + "\x00").encode("utf-16-le")
    hmem = k.GlobalAlloc(GMEM_MOVEABLE, len(data))
    if not hmem:
        return False
    ptr = k.GlobalLock(hmem)
    if not ptr:
        k.GlobalFree(hmem)
        return False
    ctypes.memmove(ptr, data, len(data))
    k.GlobalUnlock(hmem)
    import time
    opened = False
    for _ in range(4):
        if u.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.025)
    if not opened:
        k.GlobalFree(hmem)
        return False
    try:
        u.EmptyClipboard()
        if not u.SetClipboardData(CF_UNICODETEXT, hmem):
            k.GlobalFree(hmem)
            return False
        # Clipboard now owns hmem
        return True
    finally:
        u.CloseClipboard()
