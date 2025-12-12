# -*- mode: python ; coding: utf-8 -*-
# Build spec for Sysinternals Security Scanner v2.0

block_cipher = None

a = Analysis(
    ['main_gui_v2.py'],  # New GUI with all modules
    pathex=[],
    binaries=[],
    datas=[
        ('sysinternals_config.json', '.'),
        ('SysinternalsSuite', 'SysinternalsSuite'),
    ],
    hiddenimports=[
        # GUI
        'tkinter',
        'tkinter.ttk',
        'tkinter.filedialog',
        'tkinter.messagebox',
        'tkinter.scrolledtext',

        # Original modules
        'security_scanner',
        'threat_analyzer',
        'report_generator',

        # NEW v2.0 modules
        'network_analyzer',
        'process_analyzer',
        'registry_analyzer',
        'disk_analyzer',
        'advanced_threat_database',

        # NEW v2.1 - Virus Scanner
        'virus_scanner',

        # Standard library
        'subprocess',
        'json',
        'pathlib',
        'datetime',
        'threading',
        'webbrowser',
        'hashlib',
        'winreg',
        're',
        'socket',
        'tempfile',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SysinternalsSecurityScanner_v2',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,  # No console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
    uac_admin=True,  # Request admin privileges
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SysinternalsSecurityScanner_v2',
)
