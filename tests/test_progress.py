"""Unit tests for the terminal progress bar."""

import io
import threading
import unittest

from portscanner.utils.progress import ProgressBar, format_duration


class TestFormatDuration(unittest.TestCase):
    def test_seconds(self):
        self.assertEqual(format_duration(2.34), "2.3s")

    def test_minutes(self):
        self.assertEqual(format_duration(65), "1m05s")

    def test_negative_is_clamped(self):
        self.assertEqual(format_duration(-5), "0.0s")


class TestProgressBar(unittest.TestCase):
    def test_renders_percentage_and_counts(self):
        stream = io.StringIO()
        bar = ProgressBar(10, label="Scanning", stream=stream)
        bar.advance(5)
        bar.finish()
        output = stream.getvalue()
        self.assertIn("Scanning", output)
        self.assertIn("5/10", output)
        self.assertIn("50.0%", output)
        self.assertIn("10/10", output)
        self.assertIn("100.0%", output)
        self.assertTrue(output.endswith("\n"))

    def test_eta_shown_after_first_advance(self):
        stream = io.StringIO()
        bar = ProgressBar(4, stream=stream)
        bar.advance()
        self.assertIn("ETA", stream.getvalue())

    def test_elapsed_shown(self):
        stream = io.StringIO()
        ProgressBar(4, stream=stream)
        self.assertIn("elapsed", stream.getvalue())

    def test_custom_unit(self):
        stream = io.StringIO()
        bar = ProgressBar(3, stream=stream, unit="hosts")
        bar.finish()
        self.assertIn("3/3 hosts", stream.getvalue())

    def test_disabled_bar_renders_nothing(self):
        stream = io.StringIO()
        bar = ProgressBar(10, stream=stream, enabled=False)
        bar.advance(3)
        bar.finish()
        self.assertEqual(stream.getvalue(), "")

    def test_advance_capped_at_total(self):
        bar = ProgressBar(5, stream=io.StringIO())
        bar.advance(10)
        self.assertEqual(bar.done, 5)

    def test_write_message_appears(self):
        stream = io.StringIO()
        bar = ProgressBar(10, stream=stream)
        bar.write("22/tcp open ssh")
        self.assertIn("22/tcp open ssh\n", stream.getvalue())

    def test_thread_safe_advances(self):
        bar = ProgressBar(1000, stream=io.StringIO())

        def worker() -> None:
            for _ in range(100):
                bar.advance()

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(bar.done, 1000)


if __name__ == "__main__":
    unittest.main()
