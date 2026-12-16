import os
import tempfile
import unittest
from pathlib import Path
from typing import Iterator

from solution import (
    OWNER_ONLY,
    find_exposed_files,
    naive_write_export,
    others_have_access,
    permissions,
    write_export,
)

USUAL_UMASK = 0o022      # the default on most Linux servers
PAYROLL = ["employee,salary", "priya,90000", "omar,85000"]


class ExportTestCase(unittest.TestCase):
    """Gives each test an empty folder and the umask of a typical server."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "payroll.csv"
        previous_umask = os.umask(USUAL_UMASK)
        self.addCleanup(os.umask, previous_umask)

    def lines_while_watching(self, seen_permissions: list[int]) -> Iterator[str]:
        """Yield the payroll and note the file's permissions before every line."""
        for line in PAYROLL:
            seen_permissions.append(permissions(self.path))
            yield line


class ReproduceProblem(ExportTestCase):
    def test_file_is_readable_by_everyone_while_it_is_written(self):
        seen: list[int] = []
        naive_write_export(self.path, self.lines_while_watching(seen))
        self.assertEqual(seen, [0o644, 0o644, 0o644])

    def test_final_permissions_look_correct_so_a_review_finds_nothing(self):
        naive_write_export(self.path, PAYROLL)
        self.assertEqual(permissions(self.path), OWNER_ONLY)

    def test_reader_who_opened_the_file_early_still_gets_everything_after_chmod(self):
        early_readers = []

        def lines_with_spy() -> Iterator[str]:
            early_readers.append(open(self.path, encoding="utf-8"))
            yield from PAYROLL

        naive_write_export(self.path, lines_with_spy())
        with early_readers[0] as spy:
            self.assertIn("priya,90000", spy.read())


class FixWriteExport(ExportTestCase):
    def test_file_is_private_from_the_first_line(self):
        seen: list[int] = []
        write_export(self.path, self.lines_while_watching(seen))
        self.assertEqual(seen, [OWNER_ONLY] * 3)

    def test_careless_umask_does_not_open_the_file(self):
        os.umask(0)
        write_export(self.path, PAYROLL)
        self.assertEqual(permissions(self.path), OWNER_ONLY)

    def test_content_is_complete(self):
        write_export(self.path, PAYROLL)
        self.assertEqual(self.path.read_text(encoding="utf-8").splitlines(), PAYROLL)

    def test_existing_file_is_refused_and_not_changed(self):
        self.path.write_text("old", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            write_export(self.path, PAYROLL)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "old")

    def test_unfinished_export_is_removed(self):
        def lines_that_fail() -> Iterator[str]:
            yield PAYROLL[0]
            raise ConnectionError("database went away")

        with self.assertRaises(ConnectionError):
            write_export(self.path, lines_that_fail())
        self.assertFalse(self.path.exists())


class FixAudit(ExportTestCase):
    def test_audit_lists_only_files_open_to_others(self):
        write_export(self.path, PAYROLL)
        old_export = self.folder / "archive" / "old.csv"
        old_export.parent.mkdir()
        old_export.write_text("old", encoding="utf-8")
        self.assertEqual(find_exposed_files(self.folder), [old_export])

    def test_access_for_the_group_alone_is_reported_too(self):
        self.path.write_text("x", encoding="utf-8")
        os.chmod(self.path, 0o640)
        self.assertTrue(others_have_access(self.path))


if __name__ == "__main__":
    unittest.main()
