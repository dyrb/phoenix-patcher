"""Fetch, verify and unpack an official Discord distribution."""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

import brotli

MANIFEST_URL = (
    "https://updates.discord.com/distributions/phoenix/manifests/latest"
    "?platform=win&arch=x64&channel=development"
)
PACKAGE_HOST = "https://development.dl2.discordapp.net"
CHUNK_SIZE = 1024 * 1024
MAX_PACKAGE_SIZE = 2 * 1024**3
MAX_UNPACKED_SIZE = 4 * 1024**3
MAX_MANIFEST_SIZE = 1024 * 1024
MAX_ENTRIES = 20_000

Progress = Callable[[float], None]
CheckCancelled = Callable[[], None]


@dataclass(frozen=True)
class Distribution:
    version: str
    url: str
    sha256: str
    size: int


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a manifest or package URL to another location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected HTTP redirect ({code}).")


class TransientNetworkError(OSError):
    """A network failure that may succeed on a later attempt."""


def open_url(url: str):
    # The CDN accepts this user agent; the default urllib agent may receive 403.
    request = urllib.request.Request(
        url, headers={"User-Agent": "node", "Accept": "*/*"}
    )
    try:
        return urllib.request.build_opener(NoRedirect()).open(request, timeout=30)
    except urllib.error.HTTPError as error:
        with error:
            if error.code in (408, 429, 500, 502, 503, 504):
                raise TransientNetworkError(f"HTTP {error.code} while requesting {url}") from error
            raise ValueError(f"HTTP {error.code} while requesting {url}") from error
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise TransientNetworkError(f"Network error: {error}") from error


def read_response(response, size: int) -> bytes:
    try:
        return response.read(size)
    except (OSError, http.client.HTTPException) as error:
        raise TransientNetworkError(f"Download interrupted: {error}") from error


def retry_wait(attempt: int, check_cancelled: CheckCancelled) -> None:
    for _ in range(10 * (attempt + 1)):
        check_cancelled()
        time.sleep(0.1)


def fetch_manifest(check_cancelled: CheckCancelled) -> Distribution:
    for attempt in range(3):
        check_cancelled()
        try:
            with open_url(MANIFEST_URL) as response:
                payload = read_response(response, MAX_MANIFEST_SIZE + 1)
            break
        except TransientNetworkError:
            if attempt == 2:
                raise
            retry_wait(attempt, check_cancelled)
    if len(payload) > MAX_MANIFEST_SIZE:
        raise ValueError("Manifest exceeds the size limit.")
    try:
        info = json.loads(payload)["full"]
        version_parts = info["host_version"]
        digest = info["package_sha256"]
        size = info["package_size"]
        if not (
            isinstance(version_parts, list)
            and 1 <= len(version_parts) <= 4
            and all(type(part) is int and 0 <= part <= 999999 for part in version_parts)
        ):
            raise ValueError("Invalid distribution version.")
        version = ".".join(map(str, version_parts))
        url = f"{PACKAGE_HOST}/distro/phoenix/development/win/x64/{version}/full.distro"
        if not (
            info["url"] == url
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest)
            and type(size) is int
            and 0 < size <= MAX_PACKAGE_SIZE
        ):
            raise ValueError("Invalid distribution URL, checksum or size.")
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError("Unexpected distribution manifest format.") from error
    return Distribution(version, url, digest, size)


def download_package(
    distribution: Distribution, destination: Path,
    progress: Progress, check_cancelled: CheckCancelled,
) -> None:
    for attempt in range(3):
        check_cancelled()
        received = 0
        try:
            with open_url(distribution.url) as response, destination.open("xb") as output:
                while chunk := read_response(response, CHUNK_SIZE):
                    check_cancelled()
                    received += len(chunk)
                    if received > distribution.size:
                        raise ValueError("Package exceeds the declared size.")
                    output.write(chunk)
                    progress(received / distribution.size)
            if received != distribution.size:
                raise TransientNetworkError("Incomplete package download.")
            return
        except TransientNetworkError:
            if attempt == 2:
                raise
            destination.unlink(missing_ok=True)
            retry_wait(attempt, check_cancelled)


def verify_package(
    distribution: Distribution, package: Path,
    progress: Progress, check_cancelled: CheckCancelled,
) -> None:
    digest = hashlib.sha256()
    count = 0
    with package.open("rb") as source:
        while chunk := source.read(CHUNK_SIZE):
            check_cancelled()
            count += len(chunk)
            digest.update(chunk)
            progress(count / distribution.size)
    if count != distribution.size or digest.hexdigest() != distribution.sha256:
        raise ValueError("Package size or SHA-256 does not match the official manifest.")


def decompress_package(
    package: Path, archive: Path, progress: Progress, check_cancelled: CheckCancelled,
) -> None:
    size = package.stat().st_size
    decoder = brotli.Decompressor()
    received = written = 0
    with package.open("rb") as source, archive.open("xb") as output:
        while chunk := source.read(16 * 1024):
            check_cancelled()
            decoded = decoder.process(chunk)
            received += len(chunk)
            written += len(decoded)
            if written > MAX_UNPACKED_SIZE:
                raise ValueError("Decompressed package exceeds the size limit.")
            if shutil.disk_usage(archive.parent).free < len(decoded) + CHUNK_SIZE:
                raise OSError("Insufficient disk space for decompression.")
            output.write(decoded)
            progress(received / size)
    if not decoder.is_finished():
        raise ValueError("Incomplete Brotli stream.")


def safe_parts(name: str) -> tuple[str, ...]:
    if not name.startswith("files/"):
        raise ValueError(f"Unexpected archive path: {name!r}")
    parts = tuple(name[6:].split("/"))
    for part in parts:
        if (
            part in ("", ".", "..")
            or part.endswith((" ", "."))
            or re.search(r'[\\:*?"<>|\x00-\x1f]', part)
            or PureWindowsPath(part).is_reserved()
        ):
            raise ValueError(f"Unsafe archive path: {name!r}")
    return parts


def extract_package(
    archive: Path, destination: Path, progress: Progress,
    check_cancelled: CheckCancelled,
) -> None:
    destination.mkdir()
    seen: set[str] = set()
    total = 0
    archive_size = archive.stat().st_size
    # The destination is a new, private staging directory. No existing files
    # are overwritten, and only regular files from the files/ tree are allowed.
    with tarfile.open(archive, "r:") as tar:
        for index, entry in enumerate(tar, start=1):
            check_cancelled()
            if index > MAX_ENTRIES:
                raise ValueError("Too many archive entries.")
            if entry.name == "delta_manifest.json" and entry.isfile():
                continue
            if entry.isdir() and entry.name.rstrip("/") == "files":
                continue
            if not (entry.isfile() or entry.isdir()):
                raise ValueError(f"Unsupported archive entry: {entry.name!r}")
            parts = safe_parts(entry.name.rstrip("/") if entry.isdir() else entry.name)
            key = "/".join(parts).casefold()
            if key in seen:
                raise ValueError(f"Duplicate archive path: {entry.name!r}")
            seen.add(key)
            target = destination.joinpath(*parts)
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += entry.size
            if entry.size < 0 or total > MAX_UNPACKED_SIZE:
                raise ValueError("Archive exceeds the extraction size limit.")
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(entry)
            if source is None:
                raise ValueError("Unable to read archive entry.")
            with source, target.open("xb") as output:
                while chunk := source.read(CHUNK_SIZE):
                    check_cancelled()
                    output.write(chunk)
                    progress(min(1.0, tar.fileobj.tell() / archive_size))
    progress(1.0)
