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

It exits 1 and says why if there is no such core. It never offers a near match.
"""
import argparse
import hashlib
import os
import struct
import sys
import time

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


def locate(directory, binary, pid, start, wait):
    """The core named for this process, once it has stopped growing."""
    prefix = "core." + binary.replace("/", "_").replace(".", "_") + "."
    suffix = f".{pid}.{start}"
    deadline = time.monotonic() + wait
    size = None
    while True:
        try:
            names = os.listdir(directory)
        except OSError:
            names = []
        named = [n for n in names if n.startswith(prefix) and n.endswith(suffix)]
        if named:
            path = os.path.join(directory, named[0])
            current = os.path.getsize(path)
            if current == size:
                return path
            size = current
        elif time.monotonic() > deadline:
            return None
        time.sleep(0.5)


def find(options):
    binary = os.path.realpath(options.binary)
    path = locate(options.dir, binary, options.pid, options.start, options.wait)
    if path is None:
        return f"no core for pid {options.pid} started at {options.start}"
    core = Elf(path)
    recorded = core_process_id(core)
    if recorded != options.pid:
        return f"{path} records pid {recorded}, not {options.pid}"
    expected = file_build_id(Elf(binary))
    if expected is None:
        if not any(mapped == binary for mapped, _, _ in mapped_files(core)):
            return f"{path} does not map {binary}"
        digest = hashlib.sha256()
        with open(binary, "rb") as contents:
            for block in iter(lambda: contents.read(1 << 20), b""):
                digest.update(block)
        if digest.hexdigest() != options.sha256:
            return f"{binary} has no build id and is not the build that ran"
        print(path)
        return None
    found = core_build_id(core, binary)
    if found != expected:
        return f"{path} has build id {found}, and {binary} has {expected}"
    print(path)
    return None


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
        print(refused, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
