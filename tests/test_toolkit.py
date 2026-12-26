import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import forensic_toolkit as toolkit


SCRIPT = Path(toolkit.__file__).resolve()


class ToolkitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        self.note = self.evidence / "note.txt"
        self.note.write_bytes(b"synthetic evidence\n")
        self.report_path = self.base / "inventory.json"

    def inventory(self):
        return toolkit.collect(self.evidence, ["note.txt"])

    def save(self, report=None):
        if report is None:
            report = self.inventory()
        self.report_path.write_text(json.dumps(report), encoding="utf-8")

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            capture_output=True, text=True, encoding="utf-8", cwd=self.base,
            timeout=10,
        )

    def test_known_hash_and_size(self):
        record = self.inventory()["files"][0]
        self.assertEqual(record["sha256"], hashlib.sha256(b"synthetic evidence\n").hexdigest())
        self.assertEqual(record["size_bytes"], 19)
        self.assertEqual(record["path"], "note.txt")
        self.assertRegex(record["modified_utc"], r"\.\d{9}Z$")

    def test_deterministic_reports_and_sorted_names(self):
        (self.evidence / "a.txt").write_bytes(b"")
        first = toolkit.collect(self.evidence, ["note.txt", "a.txt"])
        second = toolkit.collect(self.evidence, ["a.txt", "note.txt"])
        self.assertEqual(first, second)
        self.assertEqual(first["files"][0]["path"], "a.txt")
        self.assertEqual(first["files"][0]["sha256"], hashlib.sha256(b"").hexdigest())

    def test_nested_relative_path(self):
        (self.evidence / "nested").mkdir()
        (self.evidence / "nested" / "log.txt").write_bytes(b"event")
        self.assertEqual(toolkit.collect(self.evidence, ["nested/log.txt"])["files"][0]["size_bytes"], 5)

    def test_no_modification_to_file(self):
        original = self.note.stat()
        self.inventory()
        self.assertEqual(self.note.read_bytes(), b"synthetic evidence\n")
        self.assertEqual(self.note.stat().st_mtime_ns, original.st_mtime_ns)

    def test_invalid_paths(self):
        for path in ["/etc/passwd", "../outside", "x/../note.txt", "./note.txt", "x//note.txt",
                     "C:/note.txt", "x\\note.txt", "CON", "a?.txt", "x\n.txt"]:
            with self.subTest(path=path), self.assertRaises(toolkit.ToolkitError):
                toolkit.collect(self.evidence, [path])

    def test_duplicate_paths(self):
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.collect(self.evidence, ["note.txt", "note.txt"])

    def test_directory_is_rejected(self):
        (self.evidence / "dir").mkdir()
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.collect(self.evidence, ["dir"])

    def test_symlink_is_rejected(self):
        outside = self.base / "outside.txt"
        outside.write_bytes(b"outside")
        link = self.evidence / "link.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Host does not permit symlink creation")
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.collect(self.evidence, ["link.txt"])

    def test_size_limit(self):
        with patch.object(toolkit, "MAX_BYTES", 4):
            with self.assertRaises(toolkit.ToolkitError):
                self.inventory()

    def test_windows_path_and_descriptor_metadata_can_differ(self):
        original_fstat = os.fstat

        def windows_style_fstat(descriptor):
            actual = original_fstat(descriptor)
            return SimpleNamespace(
                st_mode=actual.st_mode, st_dev=0, st_ino=0,
                st_size=actual.st_size,
                st_mtime_ns=actual.st_mtime_ns // 1_000_000_000 * 1_000_000_000,
                st_ctime_ns=actual.st_ctime_ns // 1_000_000_000 * 1_000_000_000,
            )

        expected = self.note.stat()
        with patch.object(toolkit, "WINDOWS", True), patch.object(toolkit.os, "fstat", side_effect=windows_style_fstat):
            record = self.inventory()["files"][0]
        self.assertEqual(record["modified_utc"], toolkit.utc_timestamp(expected.st_mtime_ns))
        self.assertEqual(record["sha256"], hashlib.sha256(self.note.read_bytes()).hexdigest())

    def test_posix_path_and_descriptor_identity_mismatch_rejected(self):
        info = self.note.stat()
        replaced = SimpleNamespace(
            st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino + 1,
            st_size=info.st_size, st_mtime_ns=info.st_mtime_ns,
            st_ctime_ns=info.st_ctime_ns,
        )
        with patch.object(toolkit, "WINDOWS", False):
            self.assertFalse(toolkit.matches_path_snapshot(info, replaced))

    def test_windows_descriptor_size_mismatch_rejected(self):
        info = self.note.stat()
        changed = SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size + 1)
        with patch.object(toolkit, "WINDOWS", True):
            self.assertFalse(toolkit.matches_path_snapshot(info, changed))

    def test_same_descriptor_change_detected_on_windows(self):
        original_fstat = os.fstat
        calls = 0

        def changing_fstat(descriptor):
            nonlocal calls
            actual = original_fstat(descriptor)
            calls += 1
            return SimpleNamespace(
                st_mode=actual.st_mode, st_dev=actual.st_dev, st_ino=actual.st_ino,
                st_size=actual.st_size, st_mtime_ns=actual.st_mtime_ns + calls,
                st_ctime_ns=actual.st_ctime_ns,
            )

        with patch.object(toolkit, "WINDOWS", True), patch.object(toolkit.os, "fstat", side_effect=changing_fstat):
            with self.assertRaisesRegex(toolkit.ToolkitError, "changed while reading"):
                self.inventory()

    def test_path_metadata_change_detected_on_windows(self):
        original_fstat = os.fstat
        calls = 0

        def changing_path_fstat(descriptor):
            nonlocal calls
            actual = original_fstat(descriptor)
            calls += 1
            if calls == 2:
                timestamp = self.note.stat().st_mtime_ns + 4_000_000_000
                os.utime(self.note, ns=(timestamp, timestamp))
            return actual

        with patch.object(toolkit, "WINDOWS", True), patch.object(toolkit.os, "fstat", side_effect=changing_path_fstat):
            with self.assertRaisesRegex(toolkit.ToolkitError, "changed while reading"):
                self.inventory()

    def test_file_count_limit(self):
        with patch.object(toolkit, "MAX_FILES", 1):
            with self.assertRaises(toolkit.ToolkitError):
                toolkit.collect(self.evidence, ["note.txt", "second.txt"])

    def test_verification_success(self):
        self.save()
        result = toolkit.verify(self.evidence, toolkit.load_report(self.report_path))
        self.assertTrue(result["all_match"])
        self.assertEqual(result["files"][0]["status"], "MATCH")

    def test_changed_content_detected_even_when_size_and_time_match(self):
        report = self.inventory()
        timestamp = self.note.stat().st_mtime_ns
        self.note.write_bytes(b"synthetic document\n")
        os.utime(self.note, ns=(timestamp, timestamp))
        result = toolkit.verify(self.evidence, report)
        self.assertFalse(result["all_match"])
        self.assertEqual(result["files"][0]["status"], "CONTENT_CHANGED")
        self.assertEqual(self.note.stat().st_size, report["files"][0]["size_bytes"])

    def test_metadata_change_separate_from_content(self):
        report = self.inventory()
        timestamp = self.note.stat().st_mtime_ns + 4_000_000_000
        os.utime(self.note, ns=(timestamp, timestamp))
        result = toolkit.verify(self.evidence, report)
        self.assertEqual(result["files"][0]["status"], "METADATA_CHANGED")

    def test_missing_file(self):
        report = self.inventory()
        self.note.unlink()
        self.assertEqual(toolkit.verify(self.evidence, report)["files"][0]["status"], "UNREADABLE")

    def test_report_rejects_path_traversal_before_verification(self):
        report = self.inventory()
        report["files"][0]["path"] = "../outside.txt"
        self.save(report)
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.load_report(self.report_path)

    def test_bad_report_hash(self):
        report = self.inventory()
        report["files"][0]["sha256"] = "bad"
        self.save(report)
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.load_report(self.report_path)

    def test_bad_report_boolean_size(self):
        report = self.inventory()
        report["files"][0]["size_bytes"] = True
        self.save(report)
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.load_report(self.report_path)

    def test_duplicate_report_keys(self):
        self.report_path.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
        with self.assertRaises(toolkit.ToolkitError):
            toolkit.load_report(self.report_path)

    def test_cli_collect_and_verify(self):
        collected = self.cli("collect", "--root", self.evidence, "note.txt")
        self.assertEqual(collected.returncode, 0, collected.stderr)
        self.assertNotIn(str(self.base), collected.stdout)
        self.assertNotIn("synthetic evidence", collected.stdout)
        self.assertEqual(json.loads(collected.stdout), self.inventory())
        self.report_path.write_text(collected.stdout, encoding="utf-8")
        verified = self.cli("verify", "--root", self.evidence, "--report", self.report_path)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertTrue(json.loads(verified.stdout)["all_match"])

    def test_cli_changed_file_exit_status(self):
        self.save()
        self.note.write_bytes(b"different")
        result = self.cli("verify", "--root", self.evidence, "--report", self.report_path)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["files"][0]["status"], "CONTENT_CHANGED")

    def test_cli_bad_input_does_not_print_partial_report(self):
        result = self.cli("collect", "--root", self.evidence, "note.txt", "missing")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Error:", result.stderr)


if __name__ == "__main__":
    unittest.main()
