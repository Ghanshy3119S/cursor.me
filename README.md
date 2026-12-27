# cursor.me

Living cursor security, quiet link inspection, RAM-only clipboard vault, and direct Windows app/service/traffic control — running as a native Edge WebView2 desktop app (no browser popups).

- **Website:** https://ghanshyamnishad.me/tools/cursor.me
- **Releases & Updates:** https://github.com/Ghanshy3119S/cursor.me/releases

## Install

Download `cursor.me-Setup.exe` from the [latest GitHub Release](https://github.com/Ghanshy3119S/cursor.me/releases/latest) (Windows x64, Administrator permissions for firewall, DNS, hosts, and service controls).

The installer creates:
- Start Menu & optional Desktop shortcuts (`cursor.me`)
- Optional Windows sign-in tray launch (`--tray`)
- Optional `MacOS Pack` cursor theme install with automatic backup & restore on uninstall

Verify downloaded binaries against `SHA256SUMS.txt`. Early beta builds are unsigned. User state & logs are stored under `%LOCALAPPDATA%\cursor.me\`.

## Key Shortcuts

- `Ctrl+Alt+V` — open RAM-only Clipboard Vault (`Enter` pastes, `clean+paste` strips trackers, secrets never stored)
- `Alt + Scroll` (configurable in `config`: `alt`, `left-click`, `right-click`, `shift+alt`) — cycle clipboard right beside your cursor and safely auto-paste inside editable text areas only
- `Ctrl+Alt+D` — inspect any highlighted link, code, file path, or text
- `Ctrl+Alt+Space` — quick command palette
- `Alt+I` — inspect latest alert & auto-solve action
- `1–7` — switch tabs (`overview`, `traffic`, `apps`, `services`, `wifi`, `powers`, `config`)

## Third-Party Credits

Bundled `MacOS Pack` cursor artwork by **jimmyxd2** (`ko-fi.com/jimmyxd2`), **antiden** (`vk.com/antiden`), and **mac-cursors.netlify.app** (with changes). Not affiliated with or endorsed by Apple Inc. See `THIRD_PARTY_NOTICES.txt`.

## Licensing Note

`cursor_me/licensing.py` currently uses local offline-verified checksummed keys (`CME-PRO-XXXX-YYYY` / `CME-TEAM-XXXX-YYYY`), a 7-day local trial, and a free Community Edition. No email or license key is transmitted externally.

## Development & Packaging

```powershell
# Run tests
python -m unittest discover -s tests -q

# Build standalone exe + Windows installer (outputs at repo root)
pyinstaller --clean --noconfirm cursor_me.spec
& "C:\Users\Ghans\AppData\Local\Programs\Inno Setup 6\ISCC.exe" installer\cursor_me.iss
```

© 2026 [ghanshyamnishad.me](https://ghanshyamnishad.me). All rights reserved.
