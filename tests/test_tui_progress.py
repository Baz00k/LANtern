import unittest

from rich.console import Console

from network_scan.tui.progress import (
    CountOrStatusColumn,
    DetailColumn,
    RichProgressObserver,
)
from unittest import mock


class ProgressColumnTests(unittest.TestCase):
    def test_progress_columns_use_detail_for_indeterminate_stages(self) -> None:
        task = mock.Mock(
            total=None,
            completed=0,
            finished=False,
            fields={"indeterminate": True, "detail": "phase 1/4"},
        )
        self.assertEqual(CountOrStatusColumn().render(task).plain, "")
        self.assertEqual(DetailColumn().render(task).plain, "phase 1/4")

    def test_progress_stop_is_idempotent(self) -> None:
        observer = RichProgressObserver(Console(record=True))
        observer.stop()
        observer.stop()


if __name__ == "__main__":
    unittest.main()
