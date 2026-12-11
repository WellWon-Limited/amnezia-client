#!/usr/bin/env python3
"""Unit tests of the Windows 7 import rules (rule 3 of check_win7_imports.py) against the committed lists.

Run: python -I deploy/win7/pecheck/test_check_win7_imports.py (the CI job Pecheck-Rules runs it).
Every exception must hold only for its exact (DLL, function) pair.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_win7_imports as c  # noqa: E402

DENY, UPDATES, SYSTEM, KNOWN = c.load_rules(os.path.join(HERE, "win8plus-imports.tsv"))


def problem(dll, fn):
    return c.system_import_problem(dll, fn, DENY, UPDATES, KNOWN)


class SystemImportRules(unittest.TestCase):
    def test_update_export_passes_only_for_its_own_dll(self):
        self.assertEqual(problem("kernel32.dll", "AddDllDirectory"), (None, "KB2533623"))
        reason, update = problem("user32.dll", "AddDllDirectory")
        self.assertIsNotNone(reason)
        self.assertIsNone(update)

    def test_ntdll_alias_only_for_the_rtl_forwarders(self):
        self.assertEqual(problem("ntdll.dll", "RtlCaptureContext"), (None, None))
        self.assertEqual(problem("ntdll.dll", "RtlVirtualUnwind"), (None, None))
        # Documented for kernel32 only, not one of the Rtl forwarders: must fail as an ntdll import.
        self.assertIn(("kernel32.dll", "CreateFileW"), KNOWN)
        self.assertIsNotNone(problem("ntdll.dll", "CreateFileW")[0])
        self.assertIsNotNone(problem("ntdll.dll", "GetSystemTimeAsFileTime")[0])

    def test_documented_name_passes_only_for_its_dll(self):
        self.assertEqual(problem("kernel32.dll", "CreateFileW"), (None, None))
        self.assertIsNotNone(problem("user32.dll", "CreateFileW")[0])

    def test_windows8_function_fails(self):
        self.assertIn("needs", problem("kernel32.dll", "GetSystemTimePreciseAsFileTime")[0])

    def test_reviewed_exception_is_exact(self):
        self.assertEqual(problem("shell32.dll", "#155"), (None, None))
        self.assertIsNotNone(problem("shell32.dll", "#156")[0])
        self.assertIsNotNone(problem("user32.dll", "#155")[0])
        self.assertEqual(problem("ntdll.dll", "NtQueryKey"), (None, None))
        self.assertIsNotNone(problem("kernel32.dll", "NtQueryKey")[0])


if __name__ == "__main__":
    unittest.main()
