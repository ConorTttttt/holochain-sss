#!/usr/bin/env python3
"""Core discovery, with a simulated clock and small synthetic core files.

The real kernel path is exercised by test-core-attribution.sh. No core dump is
generated here, and no test waits in real time.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location(
    "core_identity", Path(__file__).with_name("core-identity.py")
)
core_identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core_identity)


class Clock:
    """Time passes only in `sleep`. Runs `events`, keyed by time, as it passes."""

    def __init__(self, events=()):
        self.now = 100.0
        self.start = self.now
        self.events = sorted(events, key=lambda event: event[0])
        self.sleeps = 0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        assert seconds > 0
        self.now += seconds
        self.sleeps += 1
        while self.events and self.events[0][0] <= self.now - self.start:
            self.events.pop(0)[1]()


def note(name, kind, desc):
    pad = lambda data: data + b"\0" * (-len(data) % 4)
    return struct.pack("<III", len(name), len(desc), kind) + pad(name) + pad(desc)


def file_note(path, start=0x400000):
    encoded = os.fsencode(path) + b"\0"
    return struct.pack("<QQQQQ", 1, 4096, start, start + 4096, 0) + encoded


def elf(notes, loads=(), declared=None):
    """An ELF64 file with one PT_NOTE segment, then a PT_LOAD for each (offset,
    file size, memory size) in `loads`. `declared` overrides the header count."""
    data = b"".join(notes)
    count = 1 + len(loads)
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 16, 4)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, count if declared is None else declared)
    table = struct.pack("<IIQQQQQQ", 4, 0, 64 + 56 * count, 0, 0, len(data), len(data), 4)
    for offset, filesz, memsz in loads:
        table += struct.pack("<IIQQQQQQ", 1, 5, offset, 0x400000, 0, filesz, memsz, 4096)
    return bytes(header) + table + data


def identity_notes(pid, mapped):
    prpsinfo = bytearray(136)
    struct.pack_into("<I", prpsinfo, 24, pid)
    return [note(b"CORE\0", 3, bytes(prpsinfo)), note(b"CORE\0", 0x46494c45, file_note(mapped))]


def fake_core(pid, mapped):
    return elf(identity_notes(pid, mapped))


def core_with_memory(pid, mapped, filesz, memsz=None, written=None, offset=None):
    """A core whose identity notes are followed by one memory segment of `filesz`
    bytes in the file, of which `written` are actually there."""
    notes = identity_notes(pid, mapped)
    start = len(elf(notes, [(0, 0, 0)]))
    load = (start if offset is None else offset, filesz, filesz if memsz is None else memsz)
    written = filesz if written is None else written
    return elf(notes, [load]) + b"\xaa" * written


SHDR = "<IIQQQQIIQQ"
SHT_PROGBITS, SHT_NOBITS = 1, 8


def section(kind=0, offset=0, size=0, link=0, info=0):
    return struct.pack(SHDR, 0, kind, 0, 0, offset, size, link, info, 0, 0)


def with_sections(data, sections, shoff=None, shentsize=64, shnum=None, shstrndx=0, phnum=None):
    """`data` with a section header table of `sections` appended, its header
    declaring the table at `shoff` (default: where it was put) with `shnum`
    entries (default: as many as there are)."""
    data = bytearray(data)
    struct.pack_into("<Q", data, 40, len(data) if shoff is None else shoff)
    count = len(sections) if shnum is None else shnum
    struct.pack_into("<HHH", data, 58, shentsize, count, shstrndx)
    if phnum is not None:
        struct.pack_into("<H", data, 56, phnum)
    return bytes(data) + b"".join(sections)


class Scene(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = os.path.realpath(directory.name)
        # No build id, so identity rests on the mapping and the hash.
        self.binary = os.path.join(self.dir, "crasher")
        Path(self.binary).write_bytes(elf([]))
        self.sha256 = hashlib.sha256(Path(self.binary).read_bytes()).hexdigest()

    def core_path(self, pid=7, start=99, binary=None):
        name = (binary or self.binary).replace("/", "_").replace(".", "_")
        return os.path.join(self.dir, f"core.{name}.1000.boot.{pid}.{start}")

    def write(self, data=None, **name):
        path = self.core_path(**name)
        Path(path).write_bytes(data if data is not None else fake_core(7, self.binary))
        return path

    def find(self, clock, wait=10):
        options = argparse.Namespace(
            dir=self.dir, binary=self.binary, pid=7, start=99, sha256=self.sha256, wait=wait
        )
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            refused = core_identity.find(options, clock, clock.sleep)
        return refused, printed.getvalue().strip()

    def refused_as_incomplete(self, data, reason):
        self.write(data)
        clock = Clock()
        refused, printed = self.find(clock)
        self.assertEqual(printed, "", "an incomplete core must not be identified")
        self.assertEqual(refused.code, core_identity.INCOMPLETE_CORE, refused.message)
        self.assertIn("truncated or malformed", refused.message)
        self.assertIn(reason, refused.message)
        self.assertEqual(clock.now - clock.start, 10, "it may yet be finished")



class Discovery(Scene):
    def test_no_matching_core(self):
        clock = Clock()
        refused, printed = self.find(clock)
        self.assertEqual(refused.code, core_identity.NO_CORE)
        self.assertIn("no core", refused.message)
        self.assertEqual(printed, "")
        self.assertEqual(clock.now - clock.start, 10)

    def test_a_core_that_appears_and_completes_is_found(self):
        path = self.core_path()
        partial = fake_core(7, self.binary)
        clock = Clock(
            [
                (2, lambda: Path(path).write_bytes(partial[:64])),
                (2.5, lambda: Path(path).write_bytes(partial)),
            ]
        )
        self.assertEqual(self.find(clock), (None, path))
        self.assertLess(clock.now - clock.start, 10)

    def test_a_core_that_never_stops_growing_is_incomplete_at_the_deadline(self):
        path = self.write(b"x")
        clock = Clock()
        real_sleep = clock.sleep

        def sleep_and_grow(seconds):
            real_sleep(seconds)
            with open(path, "ab") as core:
                core.write(b"x")

        clock.sleep = sleep_and_grow
        refused, printed = self.find(clock)
        self.assertEqual(refused.code, core_identity.INCOMPLETE_CORE)
        self.assertIn("incomplete core", refused.message)
        self.assertEqual(printed, "", "an unfinished core must not be identified")
        self.assertEqual(clock.now - clock.start, 10, "the deadline must hold")

    def test_a_core_cut_short_is_incomplete_rather_than_a_crash(self):
        self.write(fake_core(7, self.binary)[:64])
        refused, printed = self.find(Clock())
        self.assertEqual(refused.code, core_identity.INCOMPLETE_CORE)
        self.assertIn("truncated", refused.message)
        self.assertEqual(printed, "")

    def test_an_empty_core_is_not_complete(self):
        self.write(b"")
        refused, _ = self.find(Clock())
        self.assertEqual(refused.code, core_identity.INCOMPLETE_CORE)

    def test_the_deadline_applies_with_the_filesystem_mocked_too(self):
        sizes = iter(range(1, 10_000))
        clock = Clock()
        name = os.path.basename(self.core_path())
        with mock.patch.object(core_identity.os, "listdir", return_value=[name]), mock.patch.object(
            core_identity.os.path, "getsize", side_effect=lambda _: next(sizes)
        ):
            complete, paths = core_identity.locate(
                self.dir, self.binary, 7, 99, 5, clock, clock.sleep
            )
        self.assertFalse(complete)
        self.assertEqual(paths, [self.core_path()])
        self.assertEqual(clock.sleeps, 10)

    def test_a_core_that_vanishes_does_not_crash_the_search(self):
        name = os.path.basename(self.core_path())
        clock = Clock()
        with mock.patch.object(core_identity.os, "listdir", return_value=[name]), mock.patch.object(
            core_identity.os.path, "getsize", side_effect=FileNotFoundError
        ):
            self.assertEqual(
                core_identity.locate(self.dir, self.binary, 7, 99, 1, clock, clock.sleep),
                (False, []),
            )

    def test_zero_wait_still_returns(self):
        self.write()
        complete, paths = core_identity.locate(
            self.dir, self.binary, 7, 99, 0, Clock(), Clock().sleep
        )
        self.assertFalse(complete)
        self.assertEqual(paths, [self.core_path()])

    def test_a_core_recording_another_process_is_refused(self):
        self.write(fake_core(8, self.binary))
        refused, printed = self.find(Clock())
        self.assertEqual(refused.code, core_identity.NO_CORE)
        self.assertIn("records pid 8", refused.message)
        self.assertEqual(printed, "")

    def test_a_core_of_another_process_id_in_its_name_is_not_considered(self):
        self.write(pid=8)
        self.write(start=98)
        refused, _ = self.find(Clock())
        self.assertIn("no core", refused.message)

    def test_a_core_mapping_another_executable_is_refused(self):
        self.write(fake_core(7, "/somewhere/else"))
        refused, printed = self.find(Clock())
        self.assertIn("does not map", refused.message)
        self.assertEqual(printed, "")

    def test_a_changed_binary_is_refused(self):
        self.write()
        self.sha256 = "0" * 64
        refused, _ = self.find(Clock())
        self.assertIn("not the build that ran", refused.message)

    def test_simultaneous_crashes_each_find_only_their_own(self):
        own = self.write()
        for pid in (8, 9, 10):
            self.write(fake_core(pid, self.binary), pid=pid)
        self.assertEqual(self.find(Clock()), (None, own))

    def test_of_two_cores_under_one_name_the_true_one_is_found(self):
        name = self.core_path().replace(".boot.", ".other.")
        Path(name).write_bytes(fake_core(8, self.binary))
        own = self.write()
        self.assertEqual(self.find(Clock())[1], own)


class Completeness(Scene):
    """Identity notes prove nothing about the rest of the file."""

    def test_a_whole_core_with_memory_is_found(self):
        path = self.write(core_with_memory(7, self.binary, 4096, memsz=8192))
        self.assertEqual(self.find(Clock()), (None, path))

    def test_a_core_cut_short_after_its_identity_notes_is_refused(self):
        # The case reported: 364 bytes on disk, a segment declared up to byte 4,460.
        data = core_with_memory(7, self.binary, 4096, written=0)
        self.assertLess(len(data), 4096)
        self.refused_as_incomplete(data, f"ends at byte {len(data) + 4096} of {len(data)}")

    def test_a_core_cut_short_inside_a_memory_segment_is_refused(self):
        self.refused_as_incomplete(
            core_with_memory(7, self.binary, 4096, written=1000), "segment 1 ends at byte"
        )

    def test_an_oversized_segment_is_refused(self):
        self.refused_as_incomplete(
            core_with_memory(7, self.binary, 1 << 62, written=16), "segment 1 ends at byte"
        )

    def test_a_segment_overflowing_64_bit_offsets_is_refused(self):
        self.refused_as_incomplete(
            core_with_memory(7, self.binary, 16, written=16, offset=(1 << 64) - 8),
            "beyond 64-bit offsets",
        )

    def test_a_segment_with_more_file_than_memory_is_refused(self):
        self.refused_as_incomplete(
            core_with_memory(7, self.binary, 4096, memsz=16), "more file than memory"
        )

    def test_an_incomplete_note_descriptor_is_refused(self):
        notes = identity_notes(7, self.binary)
        whole = elf(notes)
        # The descriptor of the last note loses its final word, and the segment
        # still claims it.
        data = bytearray(whole[:-4])
        filesz_at = 64 + 32
        struct.pack_into("<Q", data, filesz_at, struct.unpack_from("<Q", data, filesz_at)[0] - 4)
        self.refused_as_incomplete(bytes(data), "overruns its segment")

    def test_bytes_after_the_last_note_are_refused(self):
        data = bytearray(elf(identity_notes(7, self.binary) + [b"\1\0\0\0"]))
        self.refused_as_incomplete(bytes(data), "after the last note")

    def test_an_incomplete_program_header_table_is_refused(self):
        self.refused_as_incomplete(
            elf(identity_notes(7, self.binary), declared=40), "program header table ends"
        )

    def test_an_incomplete_elf_header_is_refused(self):
        self.refused_as_incomplete(fake_core(7, self.binary)[:40], "ELF header cut short")

    def test_a_core_that_pauses_mid_write_is_found_only_once_whole(self):
        path = self.core_path()
        whole = core_with_memory(7, self.binary, 4096)
        clock = Clock(
            [
                (1, lambda: Path(path).write_bytes(whole[:-1000])),
                # The writer stalls for several polls, then finishes.
                (6, lambda: Path(path).write_bytes(whole)),
            ]
        )
        self.assertEqual(self.find(clock), (None, path))
        self.assertGreaterEqual(clock.now - clock.start, 6)

    def test_an_unreadable_core_is_not_complete(self):
        path = self.write(core_with_memory(7, self.binary, 4096))
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        if os.access(path, os.R_OK):
            self.skipTest("running with permission to read anything")
        refused, printed = self.find(Clock())
        self.assertEqual(refused.code, core_identity.INCOMPLETE_CORE)
        self.assertEqual(printed, "")


class SectionHeaders(Scene):
    """A core is whole only if its section header table, and every section it says
    is in the file, are there too."""

    def test_codex_case_a_table_declared_beyond_the_file_is_refused(self):
        # As reported: 356 bytes on disk, two 64-byte headers declared at byte 4,096,
        # so up to byte 4,224. Not even the first is there. The file is refused
        # before anything in it is read as identity.
        data = with_sections(fake_core(7, "/" + "c" * 15), [], shoff=4096, shnum=2)
        self.assertEqual(len(data), 356)
        self.refused_as_incomplete(data, "first section header ends at byte 4160 of 356")

    def test_a_table_whose_first_header_alone_is_present_is_refused(self):
        core = fake_core(7, self.binary)
        data = with_sections(core, [section()], shnum=2)
        self.refused_as_incomplete(data, f"section header table ends at byte {len(core) + 128}")

    def test_section_headers_declared_without_a_table_are_refused(self):
        data = with_sections(fake_core(7, self.binary), [], shoff=0, shnum=2)
        self.refused_as_incomplete(data, "2 section headers declared at offset 0")

    def test_a_deferred_program_header_count_without_a_table_is_refused(self):
        data = with_sections(fake_core(7, self.binary), [], shoff=0, shnum=0, phnum=0xFFFF)
        self.refused_as_incomplete(data, "no section header")

    def test_a_truncated_table_is_refused(self):
        whole = with_sections(fake_core(7, self.binary), [section(), section(SHT_PROGBITS, 64, 8)])
        self.refused_as_incomplete(whole[:-10], "section header table ends at byte")

    def test_undersized_section_headers_are_refused(self):
        data = with_sections(fake_core(7, self.binary), [section()], shentsize=32)
        self.refused_as_incomplete(data, "section headers of 32 bytes")

    def test_a_truncated_file_backed_section_is_refused(self):
        core = fake_core(7, self.binary)
        data = with_sections(core, [section(), section(SHT_PROGBITS, len(core) - 8, 4096)])
        self.refused_as_incomplete(data, "section 1 ends at byte")

    def test_a_section_overflowing_64_bit_offsets_is_refused(self):
        data = with_sections(
            fake_core(7, self.binary), [section(), section(SHT_PROGBITS, (1 << 64) - 8, 16)]
        )
        self.refused_as_incomplete(data, "section 1 ends beyond 64-bit offsets")

    def test_a_section_count_overflowing_64_bit_offsets_is_refused(self):
        data = with_sections(fake_core(7, self.binary), [section(size=1 << 60)], shnum=0)
        self.refused_as_incomplete(data, "section header table ends beyond 64-bit offsets")

    def test_an_out_of_range_name_table_index_is_refused(self):
        data = with_sections(fake_core(7, self.binary), [section(), section()], shstrndx=2)
        self.refused_as_incomplete(data, "section name table 2 of 2 sections")

    def test_a_whole_table_is_found(self):
        core = fake_core(7, self.binary)
        path = self.write(with_sections(core, [section(), section(SHT_PROGBITS, 64, len(core) - 64)]))
        self.assertEqual(self.find(Clock()), (None, path))

    def test_a_section_with_no_file_contents_needs_none(self):
        path = self.write(
            with_sections(fake_core(7, self.binary), [section(), section(SHT_NOBITS, 1 << 40, 1 << 40)])
        )
        self.assertEqual(self.find(Clock()), (None, path))

    def test_a_core_without_a_section_table_is_found(self):
        data = fake_core(7, self.binary)
        self.assertEqual(struct.unpack_from("<QHHH", data, 40), (0, 0, 0, 0))
        path = self.write(data)
        self.assertEqual(self.find(Clock()), (None, path))

    def test_extended_numbering_is_followed(self):
        # The section count, the name table index and the program header count
        # are all in the first header, as the kernel writes them for many segments.
        sections = [section(size=3, link=2, info=1), section(), section(SHT_PROGBITS, 64, 8)]
        data = with_sections(
            fake_core(7, self.binary), sections, shnum=0, shstrndx=0xFFFF, phnum=0xFFFF
        )
        path = self.write(data)
        self.assertEqual(self.find(Clock()), (None, path))

    def test_extended_numbering_declaring_more_sections_than_present_is_refused(self):
        sections = [section(size=5), section(), section()]
        data = with_sections(fake_core(7, self.binary), sections, shnum=0)
        self.refused_as_incomplete(data, "section header table ends at byte")

    def test_extended_numbering_declaring_no_sections_is_refused(self):
        data = with_sections(fake_core(7, self.binary), [section()], shnum=0)
        self.refused_as_incomplete(data, "no sections")

    def test_an_extended_name_table_index_out_of_range_is_refused(self):
        sections = [section(link=9), section()]
        data = with_sections(fake_core(7, self.binary), sections, shstrndx=0xFFFF)
        self.refused_as_incomplete(data, "section name table 9 of 2 sections")


if __name__ == "__main__":
    unittest.main()
