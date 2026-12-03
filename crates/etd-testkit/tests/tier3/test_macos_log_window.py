import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, call, patch

from batch_a_keys import KeyLeak, ProofFailure, ServiceLog
from macos_key_row import wait_for_next_log_second


class LogWindowBoundaryTest(unittest.TestCase):
    def test_same_second_excluded_even_after_early_wakeup(self):
        times = (42_800_000_000, 42_900_000_000, 42_999_000_000, 43_000_000_000)
        with patch("macos_key_row.time.time_ns", side_effect=times) as clock, \
             patch("macos_key_row.time.sleep") as sleep:
            wait_for_next_log_second()
        self.assertEqual(sleep.call_args_list, [call(0.1), call(0.001)])
        self.assertEqual(clock.call_count, 4)


class UnifiedLogControlTest(unittest.TestCase):
    def setUp(self):
        self.log = ServiceLog(SimpleNamespace(host=Path("/fixture/host"), core=Path("/fixture/core")))

    def test_canary_and_helpers_do_not_count_as_launchd(self):
        with patch.object(self.log, "read_counts", return_value=([0, 0, 0, 3], 10, True)), \
             patch("batch_a_keys.time.monotonic", side_effect=[1, 32]):
            with self.assertRaisesRegex(ProofFailure, "launchd-empty"):
                self.log.scan((), "post-uninstall")

    def test_epoch_requires_its_own_canary(self):
        with patch("batch_a_keys.subprocess.run"), \
             patch.object(self.log, "read_counts", return_value=([0, 0, 1, 0], 10, False)), \
             patch("batch_a_keys.time.monotonic", side_effect=[1, 32]):
            with self.assertRaisesRegex(ProofFailure, "canary-missing"):
                self.log.scan((), "epoch-2")

    def test_unfiltered_stream_covers_other_processes_and_requires_all_four_canaries(self):
        self.log.canaries = {f"fixture-canary-{i}" for i in range(4)}
        process = MagicMock()
        process.wait.return_value = 0
        records = [{"timestamp": "test", "processImagePath": "/other", "eventMessage": value}
                   for value in sorted(self.log.canaries)]
        def stream(rows):
            return io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
        with patch("batch_a_keys.subprocess.Popen") as popen:
            popen.return_value.__enter__.return_value = process
            process.stdout = stream(records)
            size = process.stdout.getbuffer().nbytes
            self.assertEqual(self.log.scan_full_window(()), (4, size, 4))
            self.assertNotIn("--predicate", popen.call_args.args[0])
            process.stdout = stream(records[:-1])
            with self.assertRaisesRegex(ProofFailure, "full-window-control"):
                self.log.scan_full_window(())
            process.stdout = stream(records + [{"timestamp": "test", "processImagePath": "/other",
                                               "eventMessage": "synthetic-marker"}])
            with self.assertRaises(KeyLeak) as failure:
                self.log.scan_full_window([b"synthetic-marker"])
            self.assertEqual(failure.exception.hits, 1)


if __name__ == "__main__":
    unittest.main()
