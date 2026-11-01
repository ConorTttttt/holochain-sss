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


def elf(notes):
    """An ELF64 file with one PT_NOTE segment."""
    data = b"".join(notes)
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 16, 4)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 1)
    segment = struct.pack("<IIQQQQQQ", 4, 0, 120, 0, 0, len(data), len(data), 4)
    return bytes(header) + segment + data


def fake_core(pid, mapped):
    prpsinfo = bytearray(136)
    struct.pack_into("<I", prpsinfo, 24, pid)
    return elf([note(b"CORE\0", 3, bytes(prpsinfo)), note(b"CORE\0", 0x46494c45, file_note(mapped))])


class Discovery(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
