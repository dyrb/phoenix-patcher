"""Coordinate a staged, per-user installation without changing Windows settings."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from downloader import (
    decompress_package,
    download_package,
    extract_package,
    fetch_manifest,
    verify_package,
)
from patcher import patch_executable, verify_existing_patch

Status = Callable[[str, float], None]


class Cancelled(Exception):
    """The user cancelled the installation."""


@dataclass(frozen=True)
class InstallResult:
    directory: Path
    executable: Path
    version: str
    patched: bool
    reused: bool = False


def check_platform() -> None:
    if sys.platform != "win32":
        raise ValueError("This release supports Windows only.")
    if sys.getwindowsversion().major < 10:
        raise ValueError("Windows 10 or later is required.")
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise ValueError("Please use 64-bit Python.")
    # Detect the native OS architecture even when Python runs under emulation.
    process_machine = ctypes.c_ushort()
    native_machine = ctypes.c_ushort()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    try:
        query = kernel.IsWow64Process2
    except AttributeError as error:
        raise ValueError("This Windows build does not expose the required architecture API.") from error
    query.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort)]
    query.restype = ctypes.c_int
    if not query(kernel.GetCurrentProcess(), ctypes.byref(process_machine), ctypes.byref(native_machine)):
        raise ctypes.WinError(ctypes.get_last_error())
    if native_machine.value != 0x8664:
        raise ValueError("Native Windows x64 is required. ARM64 and x86 are not supported.")


def verify_signature(executable: Path) -> None:
    """Check Authenticode using the built-in Windows PowerShell executable."""
    # A fixed command and an environment variable avoid interpolating file paths
    # into PowerShell source. The command performs no network or system changes
    # itself; Windows may consult certificate revocation services.
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
        "$s = Get-AuthenticodeSignature -LiteralPath $env:PHOENIX_VERIFY_FILE; "
        "$name = if ($s.SignerCertificate) { "
        "$s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) "
        "} else { '' }; "
        "@{status=$s.Status.ToString(); signer=$name} | ConvertTo-Json -Compress"
    )
    env = os.environ.copy()
    env["PHOENIX_VERIFY_FILE"] = str(executable)
    result = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, timeout=120, env=env, check=False,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        raise ValueError("Windows could not verify the executable's signature.")
    try:
        data = json.loads(result.stdout.decode("utf-8-sig"))
        status = data["status"]
        signer = data["signer"]
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("Unexpected signature verification output.") from error
    normalized = "".join(char for char in signer.casefold() if char.isalnum())
    if status != "Valid" or normalized != "discordinc":
        raise ValueError(f"Signature verification failed: {status}; publisher: {signer or 'Unknown'}.")


def find_executable(directory: Path) -> Path:
    candidates = [directory / name for name in ("DiscordDevelopment.exe", "Discord.exe")]
    found = [candidate for candidate in candidates if candidate.is_file()]
    if len(found) != 1:
        raise ValueError("Expected exactly one Discord executable in the official package.")
    return found[0]


def install(
    root: Path, apply_patch: bool, require_signature: bool,
    status: Status, cancel: Event,
) -> InstallResult:
    def check_cancelled() -> None:
        if cancel.is_set():
            raise Cancelled("Installation cancelled.")

    def stage(message: str, start: float, end: float) -> Callable[[float], None]:
        status(message, start)
        last = start

        def report(fraction: float) -> None:
            nonlocal last
            value = start + (end - start) * max(0.0, min(1.0, fraction))
            if value - last >= 0.003 or value == end:
                status(message, value)
                last = value

        return report

    status("Checking Windows compatibility...", 0.0)
    check_platform()
    check_cancelled()
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    status("Fetching the official manifest...", 0.02)
    distribution = fetch_manifest()
    check_cancelled()
    suffix = "-patched" if apply_patch else "-original"
    destination = root / (distribution.version + suffix)
    if destination.exists() or destination.is_symlink():
        if destination.is_symlink() or not destination.is_dir():
            raise ValueError(f"Unsafe installation directory: {destination}")
        status("Verifying existing installation...", 0.05)
        receipt = destination / ".phoenix-install.json"
        if receipt.exists():
            if receipt.is_symlink() or not receipt.is_file() or receipt.stat().st_size > 4096:
                raise ValueError("Invalid installation receipt.")
            if json.loads(receipt.read_text(encoding="utf-8")) != {"version": distribution.version, "package_sha256": distribution.sha256}:
                raise ValueError("This version has a different package identity. Move the existing folder before reinstalling.")
        executable = find_executable(destination)
        original = executable.with_suffix(executable.suffix + ".original") if apply_patch else executable
        if not original.is_file() or original.is_symlink() or executable.is_symlink():
            raise ValueError("Missing or unsafe existing executable. Move the existing folder before reinstalling.")
        if require_signature:
            if apply_patch:
                # Give Authenticode a normal executable extension, even on
                # systems where the signature provider depends on the suffix.
                with tempfile.TemporaryDirectory(prefix=".phoenix-verify-", dir=root) as temporary:
                    signed_file = Path(temporary) / executable.name
                    try:
                        os.link(original, signed_file)
                    except OSError:
                        shutil.copyfile(original, signed_file)
                    verify_signature(signed_file)
            else:
                verify_signature(original)
        check_cancelled()
        if apply_patch:
            verify_existing_patch(original, executable, stage("Verifying existing installation...", 0.10, 0.98), check_cancelled)
        check_cancelled()
        status("Installation complete.", 1.0)
        return InstallResult(destination, executable, distribution.version, apply_patch, reused=True)
    # This estimate covers the compressed file, archive, extracted files and
    # backup for the observed build. Extraction also checks actual limits.
    if shutil.disk_usage(root).free < max(3 * 1024**3, distribution.size * 5):
        raise OSError("At least 3 GB of available disk space is required for installation.")

    # Staging on the target volume permits a final directory rename. Failed or
    # cancelled installations never replace an existing client.
    with tempfile.TemporaryDirectory(prefix=".phoenix-", dir=root) as temporary:
        work = Path(temporary)
        package = work / "full.distro"
        archive = work / "full.tar"
        app = work / "app"
        download_package(distribution, package, stage(f"Downloading Phoenix {distribution.version}...", 0.04, 0.47), check_cancelled)
        verify_package(distribution, package, stage("Verifying SHA-256 and package size...", 0.47, 0.53), check_cancelled)
        decompress_package(package, archive, stage("Decompressing package...", 0.53, 0.63), check_cancelled)
        package.unlink()
        extract_package(archive, app, stage("Extracting application files...", 0.63, 0.74), check_cancelled)
        archive.unlink()
        executable = find_executable(app)
        check_cancelled()
        status("Verifying the original executable signature..." if require_signature else "Signature check disabled by user.", 0.75)
        if require_signature:
            verify_signature(executable)
        check_cancelled()
        if apply_patch:
            patched = work / "patched.exe"
            def patch_progress(value: float) -> None:
                if value < 0.60:
                    message = "Locating the compatible patch..."
                elif value < 0.80:
                    message = "Writing the patched executable..."
                else:
                    message = "Verifying the patched executable byte by byte..."
                status(message, 0.78 + value * 0.20)

            patch_executable(executable, patched, patch_progress, check_cancelled)
            # Keep Discord's original executable name and a non-executable
            # backup. Both moves affect only our private staging directory.
            backup = executable.with_suffix(executable.suffix + ".original")
            if backup.exists():
                raise ValueError("Unexpected backup file in the distribution.")
            executable.rename(backup)
            patched.rename(executable)
        check_cancelled()
        # Record the package identity only after a fully verified installation.
        receipt = app / ".phoenix-install.json"
        with receipt.open("x", encoding="utf-8") as output:
            json.dump({"version": distribution.version, "package_sha256": distribution.sha256}, output)
        status("Finalizing installation...", 0.99)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(f"Installation directory already exists: {destination}")
        app.rename(destination)
    status("Installation complete.", 1.0)
    return InstallResult(destination, destination / executable.name, distribution.version, apply_patch)
