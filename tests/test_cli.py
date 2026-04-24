import unittest

from network_scan.cli import parse_config


class CliTests(unittest.TestCase):
    def test_parse_config_defaults(self) -> None:
        config = parse_config(["--subnet", "127.0.0.1/32"])
        self.assertEqual(str(config.subnet), "127.0.0.1/32")
        self.assertTrue(config.tui)


if __name__ == "__main__":
    unittest.main()
