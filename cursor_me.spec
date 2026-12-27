# -*- mode: python ; coding: utf-8 -*-
# PyInstaller single-file standalone executable spec for cursor.me (Early Beta).
# Outputs dist\cursor.me.exe with embedded web_ui, icon, UAC manifest, and PE version info.

from pathlib import Path

from PyInstaller.utils.hooks import collect_all

block_cipher = None
ROOT = Path(SPECPATH)

wv_datas, wv_bins, wv_hidden = collect_all("webview")
pn_datas, pn_bins, pn_hidden = collect_all("pythonnet")
cl_datas, cl_bins, cl_hidden = collect_all("clr_loader")

datas = [
    (str(ROOT / "cursor_me" / "web_ui"), "cursor_me/web_ui"),
    (str(ROOT / "cursor_me" / "cursor_me.ico"), "cursor_me"),
    (str(ROOT / "assets" / "macos_cursors"), "assets/macos_cursors"),
    (str(ROOT / "LICENSE_TERMS.txt"), "."),
    (str(ROOT / "THIRD_PARTY_NOTICES.txt"), "."),
] + wv_datas + pn_datas + cl_datas

binaries = wv_bins + pn_bins + cl_bins

hiddenimports = [
    "pystray._win32",
    "PIL._tkinter_finder",
    "tkinter",
    "tkinter.ttk",
    "cursor_me.native_window",
    "webview",
    "webview.platforms.edgechromium",
    "webview.platforms.winforms",
    "pythonnet",
    "clr",
    "bottle",
    "proxy_tools",
    "cursor_me.theme_installer",
    "cursor_me.beta_tools",
    "cursor_me.service_ctrl",
    "cursor_me.licensing",
    "cursor_me.messages",
    "cursor_me.wheel_clip",
    "cursor_me.clipboard_vault",
    "cursor_me.alert_inspector",
    "cursor_me.spotlight",
    "cursor_me.auto_solve",
    "cursor_me.firewall_rules",
    "cursor_me.geoip",
    "cursor_me.downloads_watch",
    "cursor_me.link_tools",
    "cursor_me.idle_power",
    "cursor_me.selection_watch",
    "cursor_me.cursor_whisper",
    "cursor_me.cursor_skin",
    "cursor_me.studio_server",
] + wv_hidden + pn_hidden + cl_hidden

a = Analysis(
    [str(ROOT / "cursor_me_entry.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["matplotlib", "numpy", "scipy", "pandas", "pytest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="cursor.me",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    uac_admin=True,
    icon=str(ROOT / "cursor_me" / "cursor_me.ico"),
    version=str(ROOT / "version_info.txt"),
)
