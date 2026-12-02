import unittest
from unittest.mock import call, patch

from macos_key_row import wait_for_next_log_second


class LogWindowBoundaryTest(unittest.TestCase):
    def test_same_second_excluded_even_after_early_wakeup(self):
        times = (42_800_000_000, 42_900_000_000, 42_999_000_000, 43_000_000_000)
        with patch("macos_key_row.time.time_ns", side_effect=times) as clock, \
             patch("macos_key_row.time.sleep") as sleep:
            wait_for_next_log_second()
        self.assertEqual(sleep.call_args_list, [call(0.1), call(0.001)])
        self.assertEqual(clock.call_count, 4)


if __name__ == "__main__":
    unittest.main()
