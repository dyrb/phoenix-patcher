"""Coordinate a staged, per-user installation without changing Windows settings."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from downloader import (
    CHUNK_SIZE,
    MAX_UNPACKED_SIZE,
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
    reused: bool = False


def check_platform() -> None:
    if sys.version_info < (3, 10):
        raise ValueError("Python 3.10 or later is required.")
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
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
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


RECEIPT_NAME = ".phoenix-install.json"
RECEIPT_LIMIT = 8 * 1024**2


def check_plain(path: Path) -> None:
    """Reject links and Windows reparse points in the installation tree."""
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Unexpected link or reparse point: {path.name}")


def file_inventory(directory: Path, check_cancelled: Callable[[], None], progress: Callable[[float], None]) -> dict[str, str]:
    """Hash regular files, excluding the installation receipt itself."""
    files: list[Path] = []
    total = 0
    check_plain(directory)
    def walk_error(error: OSError) -> None:
        raise error

    for current, dirs, names in os.walk(directory, followlinks=False, onerror=walk_error):
        check_cancelled()
        parent = Path(current)
        for name in dirs + names:
            path = parent / name
            check_plain(path)
            if path.is_dir():
                continue
            if not path.is_file():
                raise ValueError(f"Unexpected file type: {path.name}")
            if path == directory / RECEIPT_NAME:
                continue
            total += path.stat().st_size
            files.append(path)
            if len(files) > 20_001 or total > 2 * MAX_UNPACKED_SIZE:
                raise ValueError("Installation exceeds the verification limits.")
    result: dict[str, str] = {}
    done = 0
    for path in sorted(files):
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(CHUNK_SIZE):
                check_cancelled()
                digest.update(chunk)
                done += len(chunk)
                progress(done / max(total, 1))
        result[path.relative_to(directory).as_posix()] = digest.hexdigest()
    progress(1.0)
    return result


def install(root: Path, status: Status, cancel: Event) -> InstallResult:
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

    status("Checking system...", 0.0)
    check_platform()
    check_cancelled()
    root = root.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    status("Checking latest version...", 0.02)
    distribution = fetch_manifest(check_cancelled)
    check_cancelled()
    destination = root / (distribution.version + "-patched")
    identity = {"version": distribution.version, "package_sha256": distribution.sha256}
    if destination.exists() or destination.is_symlink():
        check_plain(destination)
        if not destination.is_dir():
            raise ValueError("Installation path is not a directory.")
        receipt = destination / RECEIPT_NAME
        if not receipt.is_file():
            raise ValueError("Installation receipt missing. Move the existing folder aside and reinstall.")
        check_plain(receipt)
        if receipt.stat().st_size > RECEIPT_LIMIT:
            raise ValueError("Invalid installation receipt.")
        record = json.loads(receipt.read_text(encoding="utf-8"))
        if not isinstance(record, dict) or any(record.get(key) != value for key, value in identity.items()):
            raise ValueError("Package identity changed. Move the existing folder aside and reinstall.")
        if not isinstance(record.get("files"), dict):
            raise ValueError("Installation receipt lacks file hashes. Move the existing folder aside and reinstall.")
        if file_inventory(destination, check_cancelled, stage("Checking installed files...", 0.05, 0.55)) != record["files"]:
            raise ValueError("Installed files changed. Move the existing folder aside and reinstall.")
        executable = find_executable(destination)
        original = executable.with_suffix(executable.suffix + ".original")
        if not original.is_file():
            raise ValueError("Original executable missing.")
        status("Checking signature...", 0.56)
        with tempfile.TemporaryDirectory(prefix=".phoenix-verify-", dir=root) as temporary:
            signed_file = Path(temporary) / executable.name
            try:
                os.link(original, signed_file)
            except OSError:
                shutil.copyfile(original, signed_file)
            verify_signature(signed_file)
        check_cancelled()
        verify_existing_patch(original, executable, stage("Verifying executable...", 0.60, 0.99), check_cancelled)
        check_cancelled()
        status("Ready to launch", 1.0)
        return InstallResult(destination, executable, distribution.version, reused=True)

    def require_space(size: int) -> None:
        if shutil.disk_usage(root).free < size + CHUNK_SIZE:
            raise OSError("Insufficient disk space for the next installation stage.")

    require_space(distribution.size)

    # Work in a private directory on the destination volume until verification succeeds.
    with tempfile.TemporaryDirectory(prefix=".phoenix-", dir=root) as temporary:
        work = Path(temporary)
        package = work / "full.distro"
        archive = work / "full.tar"
        app = work / "app"
        download_package(distribution, package, stage(f"Downloading {distribution.version}...", 0.04, 0.42), check_cancelled)
        verify_package(distribution, package, stage("Verifying package...", 0.42, 0.48), check_cancelled)
        decompress_package(package, archive, stage("Decompressing...", 0.48, 0.58), check_cancelled)
        package.unlink()
        require_space(archive.stat().st_size)
        extract_package(archive, app, stage("Extracting...", 0.58, 0.69), check_cancelled)
        archive.unlink()
        executable = find_executable(app)
        check_cancelled()
        status("Checking signature...", 0.70)
        verify_signature(executable)
        check_cancelled()
        require_space(executable.stat().st_size)
        patched = work / "patched.exe"
        last_message = ""
        last_value = 0.73

        def patch_progress(value: float) -> None:
            nonlocal last_message, last_value
            message = "Locating patch..." if value < 0.60 else "Patching executable..." if value < 0.80 else "Verifying executable..."
            report_value = 0.73 + value * 0.18
            if message != last_message or report_value - last_value >= 0.003 or value == 1:
                status(message, report_value)
                last_message = message
                last_value = report_value

        patch_executable(executable, patched, patch_progress, check_cancelled)
        backup = executable.with_suffix(executable.suffix + ".original")
        if backup.exists():
            raise ValueError("Unexpected backup file in the distribution.")
        executable.rename(backup)
        patched.rename(executable)
        check_cancelled()
        inventory = file_inventory(app, check_cancelled, stage("Recording file hashes...", 0.91, 0.99))
        with (app / RECEIPT_NAME).open("x", encoding="utf-8") as output:
            json.dump({**identity, "files": inventory}, output, separators=(",", ":"))
        check_cancelled()
        status("Finalizing...", 0.99)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("Installation directory already exists.")
        app.rename(destination)
    status("Ready to launch", 1.0)
    return InstallResult(destination, destination / executable.name, distribution.version)
