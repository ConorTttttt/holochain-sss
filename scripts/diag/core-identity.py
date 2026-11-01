#!/usr/bin/env python3
"""Finds the core dump of one process, and refuses any other.

  core-identity.py find --dir D --binary B --pid P --start T [--sha256 H] [--wait S]
  core-identity.py show <core-or-binary>

`find` prints the path of the core left by process P of binary B, started at
clock tick T (field 22 of /proc/P/stat). Apport names a core after those three,
which is what makes the match exact: a process id can be reused and the newest
core can be anybody's. The core must then agree from the inside, with P in its
process notes and B's build id in the memory image of the mapped executable.
Rust test binaries here have no build id. For those, B must be mapped in the core
and still have the hash given by --sha256, taken before the process started.

It exits 1 and says why if there is no such core, and exits 3 if the core was
still being written when --wait ran out: a partial core proves nothing, so it is
never treated as found. It never offers a near match.
"""
import argparse
import collections
import hashlib
import os
import struct
import sys
import time

Refusal = collections.namedtuple("Refusal", "code message")

POLL_SECONDS = 0.5
NO_CORE, INCOMPLETE_CORE = 1, 3

PT_LOAD, PT_NOTE = 1, 4
NT_PRPSINFO, NT_FILE = 3, 0x46494c45
NT_GNU_BUILD_ID = 3


class Elf:
    def __init__(self, path):
        self.file = open(path, "rb")
        header = self.file.read(64)
        if header[:5] != b"\x7fELF\x02" or header[5] != 1:
            raise ValueError("not a little-endian ELF64 file")
        self.type = struct.unpack_from("<H", header, 16)[0]
        phoff = struct.unpack_from("<Q", header, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", header, 54)
        self.file.seek(phoff)
        table = self.file.read(phentsize * phnum)
        self.segments = [
            struct.unpack_from("<IIQQQQQQ", table, index * phentsize) for index in range(phnum)
        ]

    def read(self, offset, size):
        self.file.seek(offset)
        return self.file.read(size)

    def notes(self):
        for kind, _, offset, _, _, filesz, _, _ in self.segments:
            if kind == PT_NOTE:
                yield from parse_notes(self.read(offset, filesz))

    def read_virtual(self, address, size):
        for kind, _, offset, vaddr, _, filesz, _, _ in self.segments:
            if kind == PT_LOAD and vaddr <= address and address + size <= vaddr + filesz:
                return self.read(offset + address - vaddr, size)
        return None


def parse_notes(data):
    position = 0
    while position + 12 <= len(data):
        namesz, descsz, kind = struct.unpack_from("<III", data, position)
        position += 12
        name = data[position:position + namesz]
        position += (namesz + 3) & ~3
        yield name, kind, data[position:position + descsz]
        position += (descsz + 3) & ~3


def file_build_id(elf):
    for name, kind, desc in elf.notes():
        if name.startswith(b"GNU") and kind == NT_GNU_BUILD_ID:
            return desc.hex()
    return None


def core_process_id(core):
    for name, kind, desc in core.notes():
        if name.startswith(b"CORE") and kind == NT_PRPSINFO:
            return struct.unpack_from("<I", desc, 24)[0]
    return None


def mapped_files(core):
    """Yields (path, start address, offset in pages) from the NT_FILE note."""
    for name, kind, desc in core.notes():
        if name.startswith(b"CORE") and kind == NT_FILE:
            count = struct.unpack_from("<Q", desc, 0)[0]
            paths = desc[16 + 24 * count:].split(b"\0")
            for index in range(count):
                start, _, page = struct.unpack_from("<QQQ", desc, 16 + 24 * index)
                yield os.fsdecode(paths[index]), start, page


def core_build_id(core, binary):
    """The build id in the memory image of `binary`, as the core recorded it."""
    for path, start, page in mapped_files(core):
        if path != binary or page != 0:
            continue
        header = core.read_virtual(start, 64)
        if header is None or header[:4] != b"\x7fELF":
            continue
        phoff = struct.unpack_from("<Q", header, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", header, 54)
        table = core.read_virtual(start + phoff, phentsize * phnum)
        if table is None:
            continue
        for index in range(phnum):
            kind, _, _, vaddr, _, filesz, _, _ = struct.unpack_from(
                "<IIQQQQQQ", table, index * phentsize
            )
            if kind == PT_NOTE:
                data = core.read_virtual(start + vaddr, filesz)
                for name, note, desc in parse_notes(data or b""):
                    if name.startswith(b"GNU") and note == NT_GNU_BUILD_ID:
                        return desc.hex()
    return None


def core_sizes(directory, prefix, suffix):
    """The sizes of the cores named for this process, by path."""
    try:
        names = os.listdir(directory)
    except OSError:
        return {}
    sizes = {}
    for name in names:
        if name.startswith(prefix) and name.endswith(suffix):
            path = os.path.join(directory, name)
            try:
                sizes[path] = os.path.getsize(path)
            except OSError:
                pass
    return sizes


def locate(directory, binary, pid, start, wait, clock=time.monotonic, sleep=time.sleep):
    """Waits at most `wait` seconds for the cores named for this process to stop
    growing. Returns (complete, paths): no paths means nothing appeared, and paths
    that are not complete were still growing, or empty, at the deadline."""
    prefix = "core." + binary.replace("/", "_").replace(".", "_") + "."
    suffix = f".{pid}.{start}"
    deadline = clock() + wait
    sizes = {}
    while True:
        current = core_sizes(directory, prefix, suffix)
        if current and current == sizes and all(current.values()):
            return True, sorted(current)
        sizes = current
        remaining = deadline - clock()
        if remaining <= 0:
            return False, sorted(current)
        sleep(min(POLL_SECONDS, remaining))


def refuse_identity(path, binary, pid, sha256):
    """Why the core at `path` is not this process's, or None if it is."""
    core = Elf(path)
    recorded = core_process_id(core)
    if recorded != pid:
        return f"{path} records pid {recorded}, not {pid}"
    expected = file_build_id(Elf(binary))
    if expected is None:
        if not any(mapped == binary for mapped, _, _ in mapped_files(core)):
            return f"{path} does not map {binary}"
        digest = hashlib.sha256()
        with open(binary, "rb") as contents:
            for block in iter(lambda: contents.read(1 << 20), b""):
                digest.update(block)
        if digest.hexdigest() != sha256:
            return f"{binary} has no build id and is not the build that ran"
        return None
    found = core_build_id(core, binary)
    if found != expected:
        return f"{path} has build id {found}, and {binary} has {expected}"
    return None


def find(options, clock=time.monotonic, sleep=time.sleep):
    binary = os.path.realpath(options.binary)
    complete, paths = locate(
        options.dir, binary, options.pid, options.start, options.wait, clock, sleep
    )
    if not paths:
        return Refusal(NO_CORE, f"no core for pid {options.pid} started at {options.start}")
    if not complete:
        return Refusal(
            INCOMPLETE_CORE,
            f"incomplete core for pid {options.pid}: {paths[0]} not finished "
            f"after {options.wait}s",
        )
    reasons = []
    for path in paths:
        try:
            reason = refuse_identity(path, binary, options.pid, options.sha256)
        except (ValueError, struct.error, IndexError):
            # A writer that paused looks finished. The file can still be cut short.
            return Refusal(
                INCOMPLETE_CORE, f"incomplete core for pid {options.pid}: {path} is truncated"
            )
        if reason is None:
            print(path)
            return None
        reasons.append(reason)
    return Refusal(NO_CORE, "; ".join(reasons))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    finder = commands.add_parser("find")
    finder.add_argument("--dir", default="/var/lib/apport/coredump")
    finder.add_argument("--binary", required=True)
    finder.add_argument("--pid", type=int, required=True)
    finder.add_argument("--start", type=int, required=True)
    finder.add_argument("--sha256")
    finder.add_argument("--wait", type=float, default=60)
    show = commands.add_parser("show")
    show.add_argument("path")
    options = parser.parse_args()
    if options.command == "show":
        elf = Elf(options.path)
        print(f"pid={core_process_id(elf)} build_id={file_build_id(elf)}")
        return 0
    refused = find(options)
    if refused:
        print(refused.message, file=sys.stderr)
        return refused.code
    return 0


if __name__ == "__main__":
    sys.exit(main())
