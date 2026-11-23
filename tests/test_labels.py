import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from generate_labels import CI_GATES, disposition


class HistoricalLabelTests(unittest.TestCase):
    def setUp(self):
        self.gates = dict.fromkeys(CI_GATES, "1")
        self.gates.update(failure_attributable="UNKNOWN", vulnerability_removed="1")

    def test_requires_baseline_and_comparable_tests(self):
        self.assertEqual(disposition(self.gates), "1")
        for gate in ("vulnerability_removed", "resolver_success", "baseline_test_success", "same_test_suite"):
            self.assertEqual(disposition({**self.gates, gate: "UNKNOWN"}), "UNKNOWN")
        self.assertEqual(disposition({**self.gates, "build_success": "NA"}), "1")

    def test_failure_requires_attribution(self):
        self.gates["test_success"] = "0"
        self.assertEqual(disposition(self.gates), "UNKNOWN")
        self.gates["failure_attributable"] = "1"
        self.assertEqual(disposition(self.gates), "0")
        for gate in ("baseline_test_success", "same_test_suite"):
            self.assertEqual(disposition({**self.gates, gate: "UNKNOWN"}), "UNKNOWN")

    def test_lockfile_only_result(self):
        self.gates.update(dict.fromkeys(CI_GATES, "UNKNOWN"))
        self.assertEqual(disposition(self.gates), "UNKNOWN")
