"""Locate the Phoenix experiment gate in a Windows x64 PE and patch a copy.

The locator is deliberately fail-closed: ambiguous or unknown layouts are
rejected rather than guessed. No executable is run by this module.
"""

from __future__ import annotations

import mmap
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from downloader import CHUNK_SIZE, CheckCancelled, Progress

EXPERIMENT = b"2026-11-phoenix-app-access"
PATCH = bytes.fromhex("B0 01 C3")  # mov al, 1; ret
EXPECTED_PROLOGUE = bytes.fromhex("41 57 41")  # Reject unrecognized function entry bytes.
EXECUTABLE_SECTION = 0x20000000
PAD = b"\xCC"
RIP_REFERENCE = re.compile(
    rb"(?=([\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}))",
    re.DOTALL,
)


@dataclass(frozen=True)
class Section:
    name: bytes
    rva: int
    raw: int
    length: int
    executable: bool


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


class UnlistedReference(ValueError):
    """The reference sits in code that no exception directory entry covers."""


class PEImage:
    """Read only the PE fields needed for address and function resolution."""

    def __init__(self, data: mmap.mmap):
        self.data = data
        require(len(data) >= 64 and data[:2] == b"MZ", "Not a PE executable.")
        pe = self.u32(60)
        require(pe + 24 <= len(data) and data[pe:pe + 4] == b"PE\0\0", "Invalid PE header.")
        require(self.u16(pe + 4) == 0x8664, "Only Windows x64 executables are supported.")
        optional = pe + 24
        optional_size = self.u16(pe + 20)
        table = optional + optional_size
        require(optional_size >= 144 and table <= len(data), "Invalid PE optional header.")
        require(self.u16(optional) == 0x20B and self.u32(optional + 108) >= 4, "Invalid PE32+ header.")
        self.base = self.u64(optional + 24)
        count = self.u16(pe + 6)
        require(0 < count <= 96 and table + 40 * count <= len(data), "Invalid PE section table.")
        self.sections: list[Section] = []
        for index in range(count):
            start = table + 40 * index
            name = data[start:start + 8].rstrip(b"\0")
            virtual, rva, raw_size, raw = struct.unpack_from("<IIII", data, start + 8)
            length = min(virtual, raw_size)
            require(raw + length <= len(data), "PE section lies outside the file.")
            self.sections.append(Section(name, rva, raw, length, bool(self.u32(start + 36) & EXECUTABLE_SECTION)))
        exception_rva, exception_size = struct.unpack_from("<II", data, optional + 136)
        require(exception_size >= 12 and exception_size % 12 == 0, "Invalid exception directory.")
        self.exception_offset = self.map_rva(exception_rva, exception_size)
        self.exception_count = exception_size // 12

    def u16(self, offset: int) -> int:
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        return struct.unpack_from("<I", self.data, offset)[0]

    def u64(self, offset: int) -> int:
        return struct.unpack_from("<Q", self.data, offset)[0]

    def section(self, name: bytes) -> Section:
        matches = [section for section in self.sections if section.name == name]
        require(len(matches) == 1, f"Missing or ambiguous PE section: {name!r}.")
        return matches[0]

    def map_rva(self, rva: int, size: int) -> int:
        matches = [s.raw + rva - s.rva for s in self.sections if s.rva <= rva and rva + size <= s.rva + s.length]
        require(len(matches) == 1, "Unmapped or ambiguous PE address.")
        return matches[0]

    def function_extent(self, rva: int) -> tuple[int, int]:
        """Return the primary extent of the listed function that covers rva."""
        low, high = 0, self.exception_count
        while low < high:
            middle = (low + high) // 2
            if self.u32(self.exception_offset + middle * 12) <= rva:
                low = middle + 1
            else:
                high = middle
        require(low > 0, "No function boundary for experiment reference.")
        begin, end, unwind = struct.unpack_from("<III", self.data, self.exception_offset + (low - 1) * 12)
        if not (begin <= rva and rva + 7 <= end):
            raise UnlistedReference("Reference outside the function body.")
        seen: set[int] = set()
        while True:
            require(unwind not in seen and len(seen) < 64, "Invalid unwind chain.")
            seen.add(unwind)
            offset = self.map_rva(unwind, 4)
            if self.data[offset] >> 3 != 4:
                return begin, end
            chain = unwind + 4 + ((self.data[offset + 2] + 1) & ~1) * 2
            begin, end, unwind = struct.unpack_from("<III", self.data, self.map_rva(chain, 12))


def experiment_slots(image: PEImage, check_cancelled: CheckCancelled) -> set[int]:
    section = image.section(b".rdata")
    data = image.data
    addresses: set[int] = set()
    position = data.find(EXPERIMENT, section.raw, section.raw + section.length)
    while position != -1:
        check_cancelled()
        addresses.add(image.base + section.rva + position - section.raw)
        position = data.find(EXPERIMENT, position + 1, section.raw + section.length)
    require(bool(addresses), "Phoenix access experiment not found.")
    slots: set[int] = set()
    for region in image.sections:
        if region.executable or not region.length:
            continue
        for address in addresses:
            check_cancelled()
            # Rust string slices contain a pointer followed by their length.
            pattern = struct.pack("<QQ", address, len(EXPERIMENT))
            position = data.find(pattern, region.raw, region.raw + region.length)
            while position != -1:
                rva = region.rva + position - region.raw
                if rva % 8 == 0:
                    slots.add(image.base + rva)
                position = data.find(pattern, position + 1, region.raw + region.length)
    require(bool(slots), "Phoenix experiment table not found.")
    return slots


def helper_entry(image: PEImage, text: Section, rva: int) -> int:
    """Recover the entry of an unlisted leaf helper from the int3 run before it.

    The reference lies somewhere inside the helper, so the last int3 byte in
    front of it closes the padding that separates the helper from whatever
    precedes it. The entry is the byte right after that padding.
    """
    require(text.rva <= rva < text.rva + text.length, "Outlined reference outside the executable section.")
    at = image.map_rva(rva, 1)
    pad = image.data.rfind(PAD, 0, at)
    require(pad >= 0 and pad + 1 < at, "Outlined helper boundary is undetermined.")
    entry = pad + 1
    require(entry >= text.raw, "Outlined helper boundary is undetermined.")
    return text.rva + entry - text.raw


def references_in(
    image: PEImage, text: Section, check_cancelled: CheckCancelled,
    progress: Progress | None = None,
) -> Iterator[tuple[int, int]]:
    """Yield (rva, target) for every RIP-relative load or lea inside text."""
    data = image.data
    end = text.raw + text.length
    for start in range(text.raw, end, CHUNK_SIZE):
        check_cancelled()
        stop = min(start + CHUNK_SIZE, end)
        # Six bytes of overlap keep references that straddle a chunk boundary.
        for match in RIP_REFERENCE.finditer(data, start, min(stop + 6, end)):
            position = match.start()
            if position >= stop:
                break
            rva = text.rva + position - text.raw
            displacement = struct.unpack_from("<i", data, position + 3)[0]
            yield rva, image.base + rva + 7 + displacement
        if progress is not None:
            progress((stop - text.raw) / text.length)


def owner_functions(
    image: PEImage, text: Section, target: int, check_cancelled: CheckCancelled
) -> set[int]:
    """Return entries of listed functions that take the address of target."""
    owners: set[int] = set()
    for rva, reference in references_in(image, text, check_cancelled):
        if reference != target:
            continue
        try:
            owners.add(image.function_extent(rva)[0])
        except UnlistedReference as error:
            raise ValueError("Owner of the outlined reference is missing from the exception directory.") from error
    return owners


def locate_patch(data: mmap.mmap, progress: Progress, check_cancelled: CheckCancelled) -> int:
    image = PEImage(data)
    slots = experiment_slots(image, check_cancelled)
    text = image.section(b".text")
    require(text.executable and text.length >= 7, "Invalid executable section.")
    candidates: set[int] = set()
    for rva, reference in references_in(image, text, check_cancelled, progress):
        if reference not in slots:
            continue
        try:
            begin, finish = image.function_extent(rva)
        except UnlistedReference:
            # The optimizer can outline the experiment reference into a leaf
            # helper that carries no unwind record; the listed function taking
            # the helper's address is the actual owner in that case.
            owners = owner_functions(image, text, image.base + helper_entry(image, text, rva), check_cancelled)
            require(len(owners) == 1, f"Outlined experiment reference needs exactly one owner; got {len(owners)}.")
            begin = next(iter(owners))
            finish = image.function_extent(begin)[1]
        require(text.rva <= begin and begin + len(PATCH) <= finish <= text.rva + text.length, "Unsafe function boundary.")
        candidates.add(text.raw + begin - text.rva)
    require(len(candidates) == 1, f"Expected one patch location; found {len(candidates)}.")
    offset = next(iter(candidates))
    require(data[offset:offset + len(PATCH)] == EXPECTED_PROLOGUE, "Unknown function prologue; this build is not supported.")
    return offset


def patch_executable(
    original: Path, output: Path, progress: Progress,
    check_cancelled: CheckCancelled,
) -> None:
    with original.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        offset = locate_patch(data, lambda value: progress(value * 0.60), check_cancelled)
        # Exclusive creation keeps both the source and any existing output safe.
        destination = output.open("xb")
        try:
            with destination:
                for start in range(0, len(data), CHUNK_SIZE):
                    check_cancelled()
                    stop = min(start + CHUNK_SIZE, len(data))
                    destination.write(data[start:stop])
                    progress(0.60 + 0.20 * stop / len(data))
                destination.seek(offset)
                destination.write(PATCH)
            verify_pair(data, output, offset, lambda value: progress(0.80 + 0.20 * value), check_cancelled)
        except BaseException:
            # Drop a half-written copy so the next run is not blocked by "xb".
            output.unlink(missing_ok=True)
            raise


def verify_pair(
    data: mmap.mmap, output: Path, offset: int, progress: Progress,
    check_cancelled: CheckCancelled,
) -> None:
    """Verify that the output differs only by the already-supported patch."""
    with output.open("rb") as result_file, mmap.mmap(result_file.fileno(), 0, access=mmap.ACCESS_READ) as result:
        require(len(result) == len(data), "Patched file size changed.")
        for start in range(0, len(data), CHUNK_SIZE):
            check_cancelled()
            stop = min(start + CHUNK_SIZE, len(data))
            before = data[start:stop]
            after = result[start:stop]
            expected = bytearray(before)
            left = max(start, offset)
            right = min(stop, offset + len(PATCH))
            if left < right:
                expected[left - start:right - start] = PATCH[left - offset:right - offset]
            require(after == expected, "Unexpected binary modification.")
            progress(stop / len(data))


def verify_existing_patch(
    original: Path, output: Path, progress: Progress, check_cancelled: CheckCancelled,
) -> None:
    """Read and validate an existing installation without rewriting any files."""
    with original.open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        offset = locate_patch(data, lambda value: progress(value * 0.60), check_cancelled)
        verify_pair(data, output, offset, lambda value: progress(0.60 + 0.40 * value), check_cancelled)