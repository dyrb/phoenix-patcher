<div align="center">

# Phoenix Patcher

**A lightweight, unofficial Windows installer for Discord Phoenix.**

[![Build and Release](https://github.com/dyrb/phoenix-patcher/actions/workflows/build.yml/badge.svg)](https://github.com/dyrb/phoenix-patcher/actions/workflows/build.yml)
[![Latest release](https://img.shields.io/github/v/release/dyrb/phoenix-patcher?logo=github&label=release)](https://github.com/dyrb/phoenix-patcher/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/dyrb/phoenix-patcher/total?label=downloads)](https://github.com/dyrb/phoenix-patcher/releases)
[![Windows x64](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D4)](#requirements)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](#run-from-source)

<p>
  <a href="https://github.com/dyrb/phoenix-patcher/releases/latest/download/PhoenixPatcher.exe">
    <img src="https://img.shields.io/badge/DOWNLOAD-238636?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="Download Phoenix Patcher" width="260">
  </a>
</p>

[Latest release](https://github.com/dyrb/phoenix-patcher/releases/latest) · [SHA-256 checksum](https://github.com/dyrb/phoenix-patcher/releases/latest/download/SHA256SUMS.txt) · [Report an issue](https://github.com/dyrb/phoenix-patcher/issues)

</div>

## Overview

Phoenix Patcher downloads the latest available Discord Phoenix development build directly from Discord's distribution servers, verifies its integrity and applies a local access-gate patch. No Discord binaries are bundled with the installer.

<p align="center">
  <img src="gui.png" alt="Phoenix Patcher interface" width="360">
</p>

## Features

- **One-click installation** — download, extract, verify and patch from a compact graphical interface.
- **Integrity checks** — SHA-256 package verification, original Authenticode signature validation and byte-for-byte patch verification.
- **Version-aware installation** — separate version directories and verified reuse of existing installations.
- **Original executable preserved** — no overwriting existing version directories.
- **Lightweight by design** — no telemetry, background services or unnecessary dependencies.
- **Automated releases** — Windows executables built from repository source through GitHub Actions, with published SHA-256 checksums.

## Getting started

1. Download **PhoenixPatcher.exe** using the button above.
2. Open the installer, choose a destination folder and click **Install**.
3. Review the confirmation prompt and wait for installation to complete.
4. Click **Launch**.

The standalone installer does not require Python. Administrator privileges are not required for the default installation folder.

## Requirements

- Windows 10 or 11 (native x64; ARM64 and x86 are not supported).
- Internet access and sufficient disk space for the download, extracted files and executable backup.

## Run from source

Requires 64-bit Python 3.10 or later with Tcl/Tk.

```powershell
git clone https://github.com/dyrb/phoenix-patcher.git
cd phoenix-patcher
python -m pip install -r requirements.txt
pythonw main.py
```

## Build and verification

Release executables are packaged with PyInstaller on Windows runners using [GitHub Actions](https://github.com/dyrb/phoenix-patcher/actions). The [build workflow](.github/workflows/build.yml) is public and publishes a checksum alongside each executable.

To verify a downloaded release asset, compare the following output with the checksum published in the corresponding release:

```powershell
Get-FileHash .\PhoenixPatcher.exe -Algorithm SHA256
```

A matching checksum verifies the downloaded file against the published checksum; it is not a guarantee of safety or an independent code-signing certificate.

## Compatibility

The installer checks the latest manifest on each installation attempt. Matching installations are reused only after verification. Unsupported or ambiguous executable layouts are rejected. Desktop support starts at Phoenix 2.0.101497. Future Discord builds may require installer changes. Internet access is required even when reusing an existing installation. Older installations without a complete file inventory may need to be moved aside and reinstalled.

Discord development builds may be unstable. Windows compatibility has not been comprehensively tested.

## Disclaimer

This project is unofficial and is not affiliated with or endorsed by Discord Inc. It modifies the downloaded executable locally, invalidating its original digital signature. Using modified clients may violate Discord's [Terms of Service](https://discord.com/terms) and result in account restrictions. Use at your own risk.
