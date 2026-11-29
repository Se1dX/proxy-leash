# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller single-file build specification for Windows 10/11."""

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ctk_datas = collect_data_files("customtkinter")
hidden = [
    *collect_submodules("socksio"),
    *collect_submodules("customtkinter"),
    *collect_submodules("pystray"),
    "PIL.Image",
    "PIL.ImageDraw",
    "tkinter",
    "tkinter.messagebox",
    "win32com.client",
    "pythoncom",
    "pywintypes",
]

a = Analysis(
    ["../../src/proxy_leash/__main__.py"],
    pathex=["../../src"],
    binaries=[],
    datas=ctk_datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "mypy", "ruff"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="proxy-leash",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    uac_admin=False,
)
