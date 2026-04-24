import unittest
from unittest import mock

from network_scan.cli import parse_config
from network_scan.cli import main


class CliTests(unittest.TestCase):
    def test_parse_config_defaults(self) -> None:
        config = parse_config(["--subnet", "127.0.0.1/32"])
        self.assertEqual(str(config.subnet), "127.0.0.1/32")
        self.assertTrue(config.tui)

    def test_json_write_error_returns_clean_exit(self) -> None:
        with mock.patch(
            "network_scan.cli.write_json", side_effect=IsADirectoryError("bad path")
        ):
            with mock.patch(
                "network_scan.orchestrator.run_scan",
                return_value=(mock.Mock(__str__=lambda self: "127.0.0.1/32"), []),
            ):
                self.assertEqual(
                    main(["--subnet", "127.0.0.1/32", "--json", "/tmp", "--no-tui"]),
                    2,
                )

    def test_keyboard_interrupt_returns_130(self) -> None:
        with mock.patch("network_scan.cli.run_scan", side_effect=KeyboardInterrupt):
            self.assertEqual(main(["--subnet", "127.0.0.1/32", "--no-tui"]), 130)


if __name__ == "__main__":
    unittest.main()
