# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller single-file build specification for RED OS 8 / RHEL-compatible Linux."""

from PyInstaller.utils.hooks import collect_submodules

hidden = [*collect_submodules("socksio"), *collect_submodules("pystray"), "PIL.Image", "PIL.ImageDraw"]

a = Analysis(
    ["../../src/proxy_leash/__main__.py"],
    pathex=["../../src"],
    binaries=[],
    datas=[],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "customtkinter", "pytest", "mypy", "ruff"],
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
    strip=True,
    upx=False,
    console=True,
)
