import unittest
from threading import Event
from unittest import mock

from network_scan.orchestrator import run_scan


class OrchestratorTests(unittest.TestCase):
    def test_run_scan_returns_early_when_cancelled(self) -> None:
        stop_event = Event()
        stop_event.set()
        subnet, results = run_scan(
            mock.Mock(subnet=mock.Mock(), timeout=1.0, no_active=True),
            stop_event=stop_event,
        )
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
