import json
import unittest

from network_scan.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    ReasonText,
)
from network_scan.output.table import render_table
from tests.helpers import make_device


class PlainReportTests(unittest.TestCase):
    def test_default_report_is_concern_first_without_internal_score_or_confidence(self) -> None:
        device = make_device(
            open_ports=[5000, 8554],
            device_family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
            score=7,
            reasons=[ReasonText.FRIGATE_RECORDER],
        )

        report = render_table([device], verbose=False)
        header = report.splitlines()[0]

        self.assertEqual(
            header,
            f"{'IP':<15} {'Concern':<15} {'Family':<28} {'Open Ports':<18} Why",
        )
        self.assertIn("high concern", report)
        self.assertIn("Recording Hub / NVR", report)
        self.assertIn("Frigate recording hub clues detected", report)
        self.assertNotIn("Score", header)
        self.assertNotIn("Conf", header)
        self.assertNotIn("confidence", report)
        self.assertNotIn("score", report)

    def test_verbose_report_keeps_diagnostic_score_and_confidence(self) -> None:
        device = make_device(
            device_family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
            score=7,
            classification="likely camera/NVR",
            reasons=[ReasonText.FRIGATE_RECORDER],
        )

        report = render_table([device], verbose=True)
        details_line = next(line for line in report.splitlines() if line.startswith("  details: "))
        details = json.loads(details_line.removeprefix("  details: "))

        self.assertEqual(details["confidence"], ConfidenceLevel.HIGH)
        self.assertEqual(details["score"], 7)
        self.assertEqual(details["classification"], "likely camera/NVR")


if __name__ == "__main__":
    unittest.main()
