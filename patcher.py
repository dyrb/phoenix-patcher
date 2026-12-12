"""Locate and patch Phoenix gates in a Windows x64 PE.

The access gate is no longer a host experiment. Builds from 2.0.101497 look an
account grant up by name in client_access.rs, compare the lookup with -1 and
store 2 while the account is allowed, 0 otherwise. The branch guarding the
granted store is removed, so every account reaches the granted state.

The Experiments settings pane has a separate visibility dispatch. Its
Experiments entry is redirected to an always-visible sibling entry.

The locators are fail-closed: an ambiguous or unrecognised layout is rejected
rather than guessed. No executable is run by this module.
"""

from __future__ import annotations

import argparse
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Optional

PAGE = 0x1000
IMAGE_SCN_MEM_EXECUTE = 0x20000000

GRANT_NAMES = (
    b"2026-11-phoenix-app-access",
    b"2026-12-phoenix-app-access-desktop",
)

TITLES = (b"DESKTOP_EXPERIMENTS", b"Build Overrides", b"Developer Options")
MAX_PANELS = 256

DENIED = 0
GRANTED = 2
NOP = 0x90

CALL_SCAN = 47
CMP_SCAN = 32
STATE_SCAN = 0x800


@dataclass(frozen=True)
class Section:
    name: bytes
    rva: int
    raw: int
    length: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)


@dataclass(frozen=True)
class Patch:
    offset: int
    data: bytes
    kind: str


class UnlistedReference(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def at(section: Section, rva: int) -> int:
    return section.raw + rva - section.rva


class PEImage:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.base = 0
        self.sections: list[Section] = []
        self.directories: list[tuple[int, int]] = []
        self._parse()

    def _parse(self) -> None:
        require(len(self.data) >= 0x40 and self.data[:2] == b"MZ", "Not a PE file.")
        header = struct.unpack_from("<I", self.data, 0x3C)[0]
        require(self.data[header:header + 4] == b"PE\0\0", "Missing PE signature.")
        coff = header + 4
        count = struct.unpack_from("<H", self.data, coff + 2)[0]
        optional_size = struct.unpack_from("<H", self.data, coff + 16)[0]
        optional = coff + 20
        require(
            struct.unpack_from("<H", self.data, optional)[0] == 0x20B,
            "Expected PE32+.",
        )
        self.base = struct.unpack_from("<Q", self.data, optional + 24)[0]
        directory_count = struct.unpack_from("<I", self.data, optional + 108)[0]
        directory_base = optional + 112
        for index in range(min(directory_count, 16)):
            self.directories.append(
                struct.unpack_from("<II", self.data, directory_base + index * 8)
            )
        table = optional + optional_size
        for index in range(count):
            entry = table + index * 40
            name = self.data[entry:entry + 8].rstrip(b"\0")
            length = struct.unpack_from("<I", self.data, entry + 8)[0]
            rva = struct.unpack_from("<I", self.data, entry + 12)[0]
            raw = struct.unpack_from("<I", self.data, entry + 20)[0]
            characteristics = struct.unpack_from("<I", self.data, entry + 36)[0]
            if length:
                self.sections.append(Section(name, rva, raw, length, characteristics))

    def section(self, name: bytes) -> Section:
        for section in self.sections:
            if section.name == name:
                return section
        raise ValueError(f"Missing section {name.decode(errors='replace')}.")

    def function_extent(self, rva: int) -> tuple[int, int]:
        directory_rva, directory_size = (
            self.directories[3] if len(self.directories) > 3 else (0, 0)
        )
        if not directory_rva or not directory_size:
            raise UnlistedReference(rva)
        section = next(
            (s for s in self.sections if s.rva <= directory_rva < s.rva + s.length),
            None,
        )
        if section is None:
            raise UnlistedReference(rva)
        entries = []
        offset = at(section, directory_rva)
        for index in range(directory_size // 12):
            start, stop = struct.unpack_from("<II", self.data, offset + index * 12)
            if start:
                entries.append((start, stop))
        entries.sort()
        for start, stop in entries:
            if start <= rva < stop:
                return start, stop
        raise UnlistedReference(rva)


def is_code(image: PEImage, rva: int) -> bool:
    for section in image.sections:
        if section.rva <= rva < section.rva + section.length:
            return section.executable
    return False


def maps_into(image: PEImage, rva: int) -> bool:
    return any(s.rva <= rva < s.rva + s.length for s in image.sections)


def read_i8(image: PEImage, section: Section, rva: int) -> int:
    return struct.unpack_from("<b", image.data, at(section, rva))[0]


def read_i32(image: PEImage, section: Section, rva: int) -> int:
    return struct.unpack_from("<i", image.data, at(section, rva))[0]


def byte_at(image: PEImage, section: Section, rva: int) -> int:
    return image.data[at(section, rva)]


def grant_addresses(
    image: PEImage,
    rdata: Section,
    check_cancelled: Callable[[], None],
) -> set[int]:
    data = image.data
    shift = rdata.raw - rdata.rva
    addresses: set[int] = set()
    for name in GRANT_NAMES:
        cursor = rdata.raw
        while True:
            check_cancelled()
            index = data.find(name, cursor, rdata.raw + rdata.length)
            if index < 0:
                break
            addresses.add(image.base + index - shift)
            cursor = index + 1
    return addresses


def x64_references(
    image: PEImage,
    text: Section,
    slots: set[int],
    check_cancelled: Callable[[], None],
) -> Iterator[tuple[int, int, int]]:
    """Yield (start, end, target) for RIP-relative MOV/LEA references."""
    data = image.data
    end = text.rva + text.length
    for opcode in (0x8B, 0x8D):
        index = 1
        while index <= text.length - 6:
            if index % PAGE == 0:
                check_cancelled()
            offset = text.raw + index
            if data[offset] != opcode:
                offset = data.find(bytes((opcode,)), offset + 1, text.raw + text.length)
                if offset < 0:
                    break
                index = offset - text.raw
                if index > text.length - 6:
                    break
            prefix = data[offset - 1]
            if prefix in (0x48, 0x4C) and (data[offset + 1] & 0xC7) == 0x05:
                start = text.rva + index - 1
                target = image.base + start + 7 + struct.unpack_from("<i", data, offset + 2)[0]
                if target in slots:
                    yield start, start + 7, target
            index += 1


def compare_with_minus_one(image: PEImage, text: Section, rva: int) -> Optional[int]:
    data = image.data
    offset = at(text, rva)
    if not 0x48 <= data[offset] <= 0x4F or data[offset + 1] != 0x83:
        return None
    operand = data[offset + 2]
    mode = operand >> 6
    rm = operand & 7
    if mode == 3 or (operand & 0x38) != 0x38:
        return None
    end = offset + 3
    if rm == 4:
        end += 5 if mode == 0 and (data[end] & 7) == 5 else 1
    elif mode == 0 and rm == 5:
        end += 4
    end += 1 if mode == 1 else 4 if mode == 2 else 0
    if data[end] != 0xFF:
        return None
    return rva + end + 1 - offset


def jump_target(image: PEImage, text: Section, rva: int) -> Optional[int]:
    byte = byte_at(image, text, rva)
    if 0x70 <= byte <= 0x7F:
        return rva + 2 + read_i8(image, text, rva + 1)
    if byte == 0x0F and 0x80 <= byte_at(image, text, rva + 1) <= 0x8F:
        return rva + 6 + read_i32(image, text, rva + 2)
    return None


def writes_state(image: PEImage, text: Section, rva: int, state: int) -> bool:
    offset = at(text, rva)
    data = image.data
    return data[offset] == 0xC6 and data[offset + 1] >> 6 == 0 and data[offset + 2] == state


def grant_bypasses(
    image: PEImage,
    text: Section,
    names: set[int],
    check_cancelled: Callable[[], None],
) -> list[int]:
    """Return the conditional branches guarding the granted access store."""
    if not names:
        return []
    data = image.data
    guards: set[int] = set()
    end = text.rva + text.length
    index = text.rva + 1
    while index <= end - 7:
        if index % PAGE == 0:
            check_cancelled()
        offset = at(text, index)
        if data[offset] != 0x8D:
            found = data.find(b"\x8d", offset + 1, text.raw + text.length)
            if found < 0:
                break
            index = text.rva + found - text.raw
            continue
        start = index - 1
        if (byte_at(image, text, start) & 0xF8) != 0x48:
            index += 1
            continue
        if (data[offset + 1] & 0xC7) != 0x05:
            index += 1
            continue
        target = image.base + start + 7 + read_i32(image, text, index + 2)
        if target not in names:
            index += 1
            continue

        call = start + 7
        last = min(end - 6, start + CALL_SCAN)
        while call < last:
            byte = byte_at(image, text, call)
            if byte == 0xE8 or (byte == 0xFF and byte_at(image, text, call + 1) == 0x15):
                break
            call += 1
        if call >= last:
            index += 1
            continue
        returned = call + (5 if byte_at(image, text, call) == 0xE8 else 6)

        for comparison in range(returned, min(returned + CMP_SCAN, end)):
            compared = compare_with_minus_one(image, text, comparison)
            if compared is None:
                continue
            denial = jump_target(image, text, compared)
            if denial is None or denial > end - 3 or not writes_state(image, text, denial, DENIED):
                break
            operand = byte_at(image, text, denial + 1)
            limit = min(end - 3, denial + STATE_SCAN)
            for offset_rva in range(max(text.rva + 2, denial - STATE_SCAN), limit):
                if offset_rva == denial:
                    continue
                if byte_at(image, text, offset_rva + 1) != operand:
                    continue
                if not writes_state(image, text, offset_rva, GRANTED):
                    continue
                guard = offset_rva - 2
                target_after = jump_target(image, text, guard)
                if target_after is not None and target_after > offset_rva + 2:
                    guards.add(guard)
                break
            break
        index += 1
    return list(guards)


def locate_gate(
    image: PEImage,
    check_cancelled: Callable[[], None],
) -> list[Patch]:
    rdata = image.section(b".rdata")
    text = image.section(b".text")
    require(text.executable and text.length >= 16, "Invalid executable section.")
    names = grant_addresses(image, rdata, check_cancelled)
    guards = grant_bypasses(image, text, names, check_cancelled)
    require(
        bool(guards),
        "No Phoenix account grant branch found"
        f" ({len(names)} grant name reference(s)).",
    )
    return [Patch(at(text, guard), b"\x90\x90", "account-grant") for guard in sorted(guards)]


def string_addresses(image: PEImage, section: Section, needle: bytes) -> list[int]:
    data = image.data
    shift = section.raw - section.rva
    result: list[int] = []
    cursor = section.raw
    while True:
        index = data.find(needle, cursor, section.raw + section.length)
        if index < 0:
            return result
        result.append(image.base + index - shift)
        cursor = index + 1


def matches(image: PEImage, text: Section, rva: int, *expected: int) -> bool:
    offset = at(text, rva)
    return image.data[offset:offset + len(expected)] == bytes(expected)


def read_x64_jump_table(
    image: PEImage,
    text: Section,
    offset: int,
) -> Optional[dict]:
    """Decode LEA table; MOVSXD target, [table + index * 4]; ADD target, table; JMP target.

    ``offset`` is relative to the start of the text section.
    """
    data = image.data
    length = text.length
    if offset > length - 16 or (data[text.raw + offset] & 0xFB) != 0x48:
        return None
    raw = text.raw + offset
    if data[raw + 1] != 0x8D:
        return None

    lea = data[raw + 2]
    table = ((data[raw] & 4) << 1) | ((lea >> 3) & 7)
    rex, _, operand, sib = data[raw + 7:raw + 11]
    target = ((rex & 4) << 1) | ((operand >> 3) & 7)
    index = ((rex & 2) << 2) | ((sib >> 3) & 7)
    move_rex = 0x48 | ((target >> 3) << 2) | ((index >> 3) << 1) | (table >> 3)
    move_operand = 4 | ((target & 7) << 3)
    move_sib = 0x80 | ((index & 7) << 3) | (table & 7)
    if (
        (lea & 0xC7) != 5
        or data[raw + 7:raw + 11] != bytes((move_rex, 0x63, move_operand, move_sib))
        or (table & 7) == 5
        or table == 4
        or index == 4
        or target == 4
        or table == index
        or target == table
    ):
        return None

    add = offset + 11
    add_raw = text.raw + add
    opcode = data[add_raw + 1]
    reg, rm = (table, target) if opcode == 0x01 else (target, table)
    add_rex = 0x48 | ((reg >> 3) << 2) | (rm >> 3)
    add_operand = 0xC0 | ((reg & 7) << 3) | (rm & 7)
    jump = (0xFF, 0xE0 | target) if target < 8 else (0x41, 0xFF, 0xE0 | (target & 7))
    if opcode not in (0x01, 0x03):
        return None
    expected = bytes((add_rex, opcode, add_operand, *jump))
    if data[add_raw:add_raw + len(expected)] != expected:
        return None

    table_address = image.base + text.rva + offset + 7 + struct.unpack_from(
        "<i", data, raw + 3
    )[0]
    return {
        "address": table_address,
        "branchBase": table_address,
        "entrySize": 4,
        "scale": 1,
        "end": add + 3 + len(jump),
        "index": index,
        "table": table,
        "target": target,
    }


def x64_returns_true(image: PEImage, text: Section, target: int) -> bool:
    rva = target - image.base
    if not text.rva <= rva < text.rva + text.length:
        return False
    return matches(image, text, rva, 0xB0, 0x01, 0xC3) or matches(
        image, text, rva, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3
    )


def read_x64_visibility_dispatch(
    image: PEImage,
    text: Section,
    offset: int,
) -> Optional[dict]:
    table = read_x64_jump_table(image, text, offset)
    if not table or 0 in (table["index"], table["table"], table["target"]):
        return None

    data = image.data
    jump = offset - 2
    if jump < 8 or data[text.raw + jump] != 0x77:
        return None
    if data[text.raw + jump - 3] != 0x83:
        return None

    limit = data[text.raw + jump - 1]
    operand = data[text.raw + jump - 2]
    compare_rex = (data[text.raw + jump - 4] & 0xF8) == 0x40
    index = (operand & 7) | (
        8 if compare_rex and data[text.raw + jump - 4] & 1 else 0
    )
    lea_end = jump - 4 if compare_rex else jump - 3
    lea_rex = (data[text.raw + lea_end - 4] & 0xF8) == 0x40
    start = lea_end - 4 if lea_rex else lea_end - 3
    start_raw = text.raw + start
    lea_operand = data[start_raw + (1 if lea_rex else 0) + 1]
    destination = (lea_operand >> 3) & 7
    first_panel = -struct.unpack_from("<b", data, text.raw + lea_end - 1)[0]
    if (
        start < 0
        or data[start_raw + (1 if lea_rex else 0)] != 0x8D
        or operand >> 6 != 3
        or lea_operand >> 6 != 1
        or (
            (destination + 8 if lea_rex and data[start_raw] & 4 else destination)
            != index
        )
        or first_panel < 0
        or limit > 0x7F
    ):
        return None
    table.update(start=start, firstPanel=first_panel, count=limit + 1)
    return table


def read_targets(
    image: PEImage,
    rodata: Section,
    table: dict,
    start: int,
    end: int,
    count: int = MAX_PANELS,
) -> Optional[tuple[int, int, list[int]]]:
    address = table["address"]
    if not image.base + rodata.rva <= address < image.base + rodata.rva + rodata.length:
        return None
    data = image.data
    offset = address - image.base - rodata.rva
    targets: list[int] = []
    limit = min(offset + count * table["entrySize"], rodata.length)
    entry = offset
    while entry + table["entrySize"] <= limit:
        displacement = struct.unpack_from("<i", data, rodata.raw + entry)[0]
        target = table["branchBase"] + displacement * table["scale"]
        if target < start or target >= end:
            break
        targets.append(target)
        entry += table["entrySize"]
    return rodata.raw, offset, targets


def find_title_table(
    image: PEImage,
    text: Section,
    rodata: Section,
    check_cancelled: Callable[[], None],
) -> tuple[dict, list[int]]:
    labels = [string_addresses(image, rodata, title) for title in TITLES]
    all_targets = {address for group in labels for address in group}
    references = list(x64_references(image, text, all_targets, check_cancelled))
    candidates: list[tuple[dict, list[int]]] = []
    checked: set[int] = set()

    for reference_start, reference_end, reference_target in references:
        if reference_target not in labels[0]:
            continue
        try:
            start, end = image.function_extent(reference_start)
        except UnlistedReference:
            continue
        if start in checked:
            continue
        checked.add(start)
        within = [
            reference
            for reference in references
            if reference[0] >= start and reference[1] <= end
        ]
        branches = [
            [reference for reference in within if reference[2] in addresses]
            for addresses in labels
        ]
        if any(not branch for branch in branches):
            continue
        first_title = min(reference[0] for reference in within) - text.rva
        for offset in range(start - text.rva, first_title):
            table = read_x64_jump_table(image, text, offset)
            if not table or table["end"] > first_title:
                continue
            read = read_targets(
                image, rodata, table, image.base + table["end"], image.base + end
            )
            if not read or not read[2]:
                continue
            entries = read[2]
            panels: list[int] = []
            for branch in branches:
                indices: set[int] = set()
                for reference in branch:
                    target = max(entry for entry in entries if entry <= image.base + reference[0])
                    index = entries.index(target)
                    indices.add(index if index == entries.index(target) else -1)
                panels.append(next(iter(indices)) if len(indices) == 1 else -1)
            if all(panel >= 0 for panel in panels) and len(set(panels)) == len(TITLES):
                candidates.append((table, panels))

    require(
        len(candidates) == 1,
        f"Expected one Phoenix settings title table; found {len(candidates)}.",
    )
    return candidates[0]


def visibility_range(
    image: PEImage,
    text: Section,
    start: int,
    end: int,
) -> tuple[int, int]:
    try:
        return image.function_extent(start)
    except UnlistedReference:
        return max(text.rva, start - 128), min(text.rva + text.length, end + 128)


def locate_experiment_patch(
    image: PEImage,
    check_cancelled: Callable[[], None],
) -> Patch:
    code = image.section(b".text")
    rodata = image.section(b".rdata")
    require(code.executable and code.length >= 16, "Invalid executable section.")
    table, panels = find_title_table(image, code, rodata, check_cancelled)

    nearby = {
        table["address"] + count * table["entrySize"]
        for count in range(max(panels) + 1, MAX_PANELS + 1)
    }
    candidates: list[tuple[int, int]] = []
    for reference_start, _, reference_target in x64_references(
        image, code, nearby, check_cancelled
    ):
        dispatch = read_x64_visibility_dispatch(image, code, reference_start - code.rva)
        if not dispatch or dispatch["address"] != reference_target:
            continue
        if dispatch["count"] > MAX_PANELS:
            continue
        indices = [panel - dispatch["firstPanel"] for panel in panels]
        if any(index < 0 or index >= dispatch["count"] for index in indices):
            continue
        range_start, range_end = visibility_range(
            image, code, dispatch["start"] + code.rva, dispatch["end"] + code.rva
        )
        inline = code.rva <= dispatch["address"] - image.base < code.rva + code.length
        limit = min(range_end, dispatch["address"] - image.base) if inline else range_end
        read = read_targets(
            image,
            rodata,
            dispatch,
            image.base + range_start,
            image.base + limit,
            dispatch["count"],
        )
        if not read or len(read[2]) != dispatch["count"]:
            continue
        section_raw, base, targets = read
        experiments, build_overrides, developer_options = indices
        restricted = targets[build_overrides]
        if restricted != targets[developer_options]:
            continue
        if x64_returns_true(image, code, restricted):
            continue
        visible = {
            target
            for index, target in enumerate(targets)
            if index != experiments and x64_returns_true(image, code, target)
        }
        if len(visible) != 1:
            continue
        target = next(iter(visible))
        if targets[experiments] not in (restricted, target):
            continue
        offset = base + experiments * dispatch["entrySize"]
        source = base + targets.index(target) * dispatch["entrySize"]
        candidates.append((section_raw + offset, section_raw + source))

    require(
        len(candidates) == 1,
        "Could not uniquely identify the Phoenix Experiments visibility entry; "
        f"found {len(candidates)}.",
    )
    offset, source = candidates[0]
    return Patch(offset, image.data[source:source + 4], "experiments")


def locate_patches(
    image: PEImage,
    progress: Optional[Callable[[float], None]],
    check_cancelled: Callable[[], None],
) -> list[Patch]:
    check_cancelled()
    if progress is not None:
        progress(0.05)
    patches = locate_gate(image, check_cancelled)
    check_cancelled()
    if progress is not None:
        progress(0.45)
    try:
        patches.append(locate_experiment_patch(image, check_cancelled))
    except ValueError:
        pass
    if progress is not None:
        progress(0.80)
    return patches


def verify_pair(image: PEImage, patches: list[Patch], output: bytes) -> None:
    for patch in patches:
        require(
            output[patch.offset:patch.offset + len(patch.data)] == patch.data,
            f"{patch.kind} patch did not apply.",
        )
        if patch.kind == "account-grant":
            require(
                output[patch.offset:patch.offset + 2] == b"\x90\x90",
                "Account grant branch was not removed.",
            )


def patch_executable(
    source: Path,
    destination: Path,
    progress: Optional[Callable[[float], None]] = None,
    check_cancelled: Optional[Callable[[], None]] = None,
) -> list[Patch]:
    check_cancelled = check_cancelled or (lambda: None)
    data = source.read_bytes()
    image = PEImage(data)
    patches = locate_patches(image, progress, check_cancelled)
    output = bytearray(data)
    for patch in patches:
        output[patch.offset:patch.offset + len(patch.data)] = patch.data
    verify_pair(image, patches, bytes(output))
    if progress is not None:
        progress(1.0)
    destination.write_bytes(bytes(output))
    return patches


def verify_existing_patch(
    source: Path,
    patched: Optional[Path] = None,
    progress: Optional[Callable[[float], None]] = None,
    check_cancelled: Optional[Callable[[], None]] = None,
) -> str:
    check_cancelled = check_cancelled or (lambda: None)
    image = PEImage(source.read_bytes())
    try:
        patches = locate_patches(image, None, check_cancelled)
    except ValueError as error:
        if patched is None:
            return f"no unpatched gate found ({error})"
        raise
    if progress is not None:
        progress(0.5)
    if patched is None:
        kinds = ", ".join(patch.kind for patch in patches)
        return f"gate still present ({kinds})"
    require(patched.is_file(), "Patched executable missing.")
    verify_pair(image, patches, patched.read_bytes())
    if progress is not None:
        progress(1.0)
    return "existing patch verified"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    parser.add_argument("--verify", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.verify:
        print(verify_existing_patch(arguments.source))
        return 0
    require(arguments.destination is not None, "Destination required.")
    patches = patch_executable(
        arguments.source,
        arguments.destination,
        progress=lambda value: print(f"{value * 100:.0f}%"),
    )
    for patch in patches:
        print(f"patched {patch.kind} at 0x{patch.offset:x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
