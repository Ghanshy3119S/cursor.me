<div align="center">

<img src="docs/images/hero-banner.png" alt="cursor.me — Living Cursor Security & Direct Traffic Control" width="100%" />

<br />

[![Release](https://img.shields.io/github/v/release/Ghanshy3119S/cursor.me?style=flat-square&label=release&color=10b981&labelColor=0b0e14)](https://github.com/Ghanshy3119S/cursor.me/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-38bdf8?style=flat-square&labelColor=0b0e14)](https://github.com/Ghanshy3119S/cursor.me/releases/latest)
[![UI](https://img.shields.io/badge/UI-Native%20WebView2-818cf8?style=flat-square&labelColor=0b0e14)](#dashboard-showcase)
[![Downloads](https://img.shields.io/github/downloads/Ghanshy3119S/cursor.me/total?style=flat-square&color=f59e0b&labelColor=0b0e14)](https://github.com/Ghanshy3119S/cursor.me/releases)
[![Website](https://img.shields.io/badge/web-ghanshyamnishad.me-e2e8f0?style=flat-square&labelColor=0b0e14)](https://ghanshyamnishad.me/tools/cursor.me)

<p>
  <a href="https://github.com/Ghanshy3119S/cursor.me/releases/latest/download/cursor.me-Setup.exe"><strong>Download Setup (.exe)</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Ghanshy3119S/cursor.me/releases/latest/download/cursor.me.exe">Portable (.exe)</a>
  &nbsp;·&nbsp;
  <a href="https://ghanshyamnishad.me/tools/cursor.me">Website</a>
  &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Ghanshy3119S/cursor.me/issues">Report Bug</a>
</p>

</div>

---

**`cursor.me`** is a lightweight Windows desktop security companion that **lives quietly inside your mouse cursor**. It stays your normal default cursor until something actually needs your attention — then smoothly morphs to alert, scan, or guide you right at the tip, backed by a direct Obsidian Glass control center running natively via **Edge WebView2** (zero browser popups).

### What it can do

| Capability | Details |
| :--- | :--- |
| **Living Cursor Engine** | Hotspot-pinned Euclidean SDF morphs between your default/macOS cursor and `04 Comet` across **14 Windows cursor types** (`Arrow`, `Hand`, `IBeam`, `Wait`, `Resize`, `Move`, `No`, `Help`, …) at **20 / 30 / 60 FPS**. |
| **Live Traffic & World Map** | See every outbound/inbound connection, country arc, org/ISP, blocked route, and per-app risk score in real time — exportable as CSV or JSON. |
| **Direct App & Service Control** | Inspect running processes (redacted command lines), kill PIDs, cut network access, or start/stop/restart Windows services with core OS protection allowlists. |
| **Firewall, DNS & Shields** | One-click Ad & Tracker shield, Adult/Porn DNS+Hosts ban, Tor & backdoor-port lockdown, IP/port blocks, and domain sinkhole rules (`0.0.0.0`). |
| **Quiet Link & Download Guard** | Stays silent on normal text, code, and filenames; warns on phishing/Tor/fake links, unmasks short links, strips tracking parameters, and watches your Downloads folder. |
| **Smart Clipboard Vault** | RAM-only clipboard manager (`Ctrl+Alt+V`) that refuses secrets/tokens, pins favorites, cleans URLs, and cycles items via mouse wheel with an **editable-target auto-paste guard**. |
| **Zero-Noise Bandwidth Glow** | Normal downloads/streams don't spam popups — bandwidth spikes trigger one brief, subtle cursor scan pulse. |
| **GitHub Auto-Update Check** | Built-in update checker polls GitHub Releases API directly, paired with a privacy-safe local bug report generator. |

---

## Dashboard Showcase

<p align="center">
  <img src="docs/images/ui-overview.png" alt="cursor.me Overview Dashboard with Live World Traffic Map" width="100%" />
</p>

<table>
  <tr>
    <td width="50%">
      <p align="center"><strong>Traffic Report ("What Goes Where")</strong></p>
      <img src="docs/images/ui-traffic.png" alt="cursor.me Traffic Report Tab" width="100%" />
    </td>
    <td width="50%">
      <p align="center"><strong>Windows Services Manager</strong></p>
      <img src="docs/images/ui-services.png" alt="cursor.me Services Manager Tab" width="100%" />
    </td>
  </tr>
</table>

<sub><i>Screenshots captured using RFC-5737 placeholder demo data (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).</i></sub>

---

## Living Cursor & Visual System

### Transparent Cursor-Only App & Tray Icon
No box, no squircle — the floating **Orbit Comet** cursor chevron stays crisp on both dark and light Windows taskbars and animates across all 6 tray states (`CHILL`, `SUS`, `SPICY`, `MAX`, `CRAWLING`, `HEALING`).

<p align="center">
  <img src="docs/images/icon-showcase.png" alt="cursor.me Transparent Icon & 6 Animated Tray States" width="100%" />
</p>

### Fluid Activation Morph (Default ↔ Comet)
<p align="center">
  <img src="docs/images/cursor-morph.png" alt="Hotspot-pinned Euclidean SDF Morph Sequences" width="100%" />
</p>

### 5 Native Frosted Popup Styles (`01 rail` – `05 capsule`)
<p align="center">
  <img src="docs/images/popup-designs.png" alt="5 Native Cursor Whisper Popup Designs" width="100%" />
</p>

<details>
<summary><strong>Preview all 14 Windows cursor types styled with 04 Comet</strong></summary>
<br />
<p align="center">
  <img src="docs/images/cursor-14-types.png" alt="All 14 Windows Cursor Types" width="100%" />
</p>
</details>

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl + Alt + V` | Open RAM-only **Clipboard Vault** (`Enter` pastes, `clean+paste` strips trackers) |
| `Alt + Scroll` | Cycle clipboard beside your cursor & auto-paste inside editable fields *(trigger configurable: `alt`, `left-click`, `right-click`, `shift+alt`)* |
| `Ctrl + Alt + D` | Inspect any highlighted link, code snippet, file path, or text |
| `Ctrl + Alt + Space` | Open quick **Command Palette** |
| `Alt + I` | Inspect latest alert & auto-solve action |
| `1` – `7` | Switch dashboard tabs (`overview`, `traffic`, `apps`, `services`, `wifi`, `powers`, `config`) |

---

## Install & Verify

1. Download **`cursor.me-Setup.exe`** (installer with Start Menu/Desktop shortcuts, optional `MacOS Pack` cursor theme, and uninstall cursor-restore hook) or **`cursor.me.exe`** (portable single-file executable) from the [latest release](https://github.com/Ghanshy3119S/cursor.me/releases/latest).
2. Run as **Administrator** when using Windows Firewall, DNS, Hosts, or Service controls.
3. Optional — verify SHA-256 against [`SHA256SUMS.txt`](SHA256SUMS.txt):

```powershell
Get-FileHash -Algorithm SHA256 .\cursor.me-Setup.exe
```

> **Early Beta note:** Binaries are currently **unsigned** (no Authenticode certificate yet), so Windows SmartScreen may prompt before launch. Always verify against `SHA256SUMS.txt` on the official release page.

---

## Privacy & Architecture

- **Zero telemetry:** All monitoring, filtering, and bug reports stay local under `%LOCALAPPDATA%\cursor.me\`.
- **No secret retention:** Clipboard Vault lives strictly in RAM and automatically skips API keys, tokens, and password-like strings; bug reports scrub secrets and omit raw IPs/MACs.
- **Safety allowlists:** Core Windows boot, DNS, firewall, and security services/processes are protected from accidental termination.
- **Offline licensing:** `cursor_me/licensing.py` currently uses local offline-verified checksummed keys (`CME-PRO-XXXX-YYYY` / `CME-TEAM-XXXX-YYYY`), a 7-day trial, and a free Community tier.
- **Resource-smart:** Adaptive idle throttling pauses tray & cursor animations when idle, caches Windows SCM lookups (202 ms → 0.004 ms warm), and skips UI polling while minimized.

---

## Third-Party Credits

Bundled `MacOS Pack` cursor artwork by **jimmyxd2** (`ko-fi.com/jimmyxd2`), **antiden** (`vk.com/antiden`), and **mac-cursors.netlify.app** (with modifications). Not affiliated with or endorsed by Apple Inc. See [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt).

---

## Development & Packaging

```powershell
# Install dependencies (Windows 10/11, Python 3.12+)
pip install -r requirements.txt

# Run unit tests
python -m unittest discover -s tests -q

# Build standalone executable + Inno Setup installer
pyinstaller --clean --noconfirm cursor_me.spec
& "C:\Users\Ghans\AppData\Local\Programs\Inno Setup 6\ISCC.exe" installer\cursor_me.iss
```

<div align="center">
  <br />
  <sub>© 2026 <a href="https://ghanshyamnishad.me">ghanshyamnishad.me</a> · <a href="LICENSE_TERMS.txt">Terms &amp; Conditions</a> · <a href="THIRD_PARTY_NOTICES.txt">Third-Party Notices</a></sub>
</div>
