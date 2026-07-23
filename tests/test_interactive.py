"""Unit tests for the interactive shell (no network access required)."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from portscanner.interactive import PROFILES, PortScannerShell


def _run(shell: PortScannerShell, method: str, arg: str = ""):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        result = getattr(shell, method)(arg)
    return result, stdout.getvalue() + stderr.getvalue()


class TestInteractiveShell(unittest.TestCase):
    def setUp(self):
        self.shell = PortScannerShell()

    def test_scan_without_arguments_shows_usage(self):
        _, out = _run(self.shell, "do_scan")
        self.assertIn("Usage", out)

    def test_scan_with_invalid_option_is_handled(self):
        # argparse raises SystemExit; the shell must survive it.
        _, out = _run(self.shell, "do_scan", "--definitely-not-an-option")
        self.assertNotIn("Traceback", out)

    def test_scan_rejects_nested_interactive(self):
        _, out = _run(self.shell, "do_scan", "example.com --interactive")
        self.assertIn("Already running", out)

    def test_history_records_commands(self):
        self.shell.precmd("scan example.com")
        self.shell.precmd("profiles")
        _, out = _run(self.shell, "do_history")
        self.assertIn("scan example.com", out)
        self.assertIn("profiles", out)

    def test_history_empty(self):
        _, out = _run(self.shell, "do_history")
        self.assertIn("No commands", out)

    def test_profiles_lists_every_profile(self):
        _, out = _run(self.shell, "do_profiles")
        for name in PROFILES:
            self.assertIn(name, out)

    def test_profiles_unknown_name(self):
        _, out = _run(self.shell, "do_profiles", "nope 127.0.0.1")
        self.assertIn("Unknown profile", out)

    def test_profiles_missing_target(self):
        _, out = _run(self.shell, "do_profiles", "quick")
        self.assertIn("Usage", out)

    def test_show_targets_empty(self):
        _, out = _run(self.shell, "do_show", "targets")
        self.assertIn("none", out)

    def test_show_reports_empty(self):
        _, out = _run(self.shell, "do_show", "reports")
        self.assertIn("none", out)

    def test_show_invalid_topic(self):
        _, out = _run(self.shell, "do_show", "bogus")
        self.assertIn("Usage", out)

    def test_exit_returns_true(self):
        result, out = _run(self.shell, "do_exit")
        self.assertTrue(result)
        self.assertIn("Goodbye", out)

    def test_quit_alias(self):
        result, _ = _run(self.shell, "do_quit")
        self.assertTrue(result)

    def test_unknown_command_message(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.shell.default("frobnicate")
        self.assertIn("Unknown command", stdout.getvalue())

    def test_emptyline_is_noop(self):
        self.assertIsNone(self.shell.emptyline())

    def test_complete_show(self):
        self.assertEqual(
            self.shell.complete_show("re", "show re", 5, 7), ["reports"]
        )

    def test_complete_profiles(self):
        self.assertEqual(
            self.shell.complete_profiles("qu", "profiles qu", 9, 11), ["quick"]
        )


if __name__ == "__main__":
    unittest.main()
