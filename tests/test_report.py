import json
import unittest

from lantern.classification_types import (
    ConcernLevel,
    ConfidenceLevel,
    DeviceFamily,
    ReasonText,
)
from lantern.output.table import render_table
from tests.helpers import make_device


class PlainReportTests(unittest.TestCase):
    def test_default_report_is_concern_first_without_internal_score_or_confidence(
        self,
    ) -> None:
        device = make_device(
            open_ports=[5000, 8554],
            device_family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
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

    def test_verbose_report_keeps_typed_diagnostics_without_score_or_classification(
        self,
    ) -> None:
        device = make_device(
            device_family=DeviceFamily.NVR_DVR_RECORDING_HUB,
            concern=ConcernLevel.HIGH,
            confidence=ConfidenceLevel.HIGH,
            evidence_tags=["frigate_recorder"],
            reasons=[ReasonText.FRIGATE_RECORDER],
        )

        report = render_table([device], verbose=True)
        details_line = next(
            line for line in report.splitlines() if line.startswith("  details: ")
        )
        details = json.loads(details_line.removeprefix("  details: "))

        self.assertEqual(details["confidence"], ConfidenceLevel.HIGH)
        self.assertEqual(details["concern"], ConcernLevel.HIGH)
        self.assertEqual(details["family"], DeviceFamily.NVR_DVR_RECORDING_HUB)
        self.assertEqual(details["evidence_tags"], ["frigate_recorder"])
        self.assertNotIn("score", details)
        self.assertNotIn("classification", details)


if __name__ == "__main__":
    unittest.main()
