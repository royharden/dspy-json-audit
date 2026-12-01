import unittest
from unittest.mock import patch

import audit
from audit import BatchAborted, Case, FIXTURE, Result
from dspy.utils.exceptions import AdapterParseError


class AuditTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(audit.classify(FIXTURE[0].completion), "accepted")

    def test_missing(self):
        with self.assertRaises(AdapterParseError) as caught:
            audit.dspy.JSONAdapter().parse(Result, FIXTURE[1].completion)
        self.assertIs(type(caught.exception), AdapterParseError)
        self.assertEqual(caught.exception.parsed_result, {"label": "accept"})
        self.assertEqual(audit.classify(FIXTURE[1].completion), "missing_field")

    def test_non_object(self):
        with self.assertRaises(AdapterParseError) as caught:
            audit.dspy.JSONAdapter().parse(Result, FIXTURE[2].completion)
        self.assertIs(type(caught.exception), AdapterParseError)
        self.assertIsNone(caught.exception.parsed_result)
        self.assertEqual(audit.classify(FIXTURE[2].completion), "parse_error")

    def test_label(self):
        self.assertEqual(audit.classify(FIXTURE[3].completion), "invalid_label")

    def test_unknown(self):
        self.assertEqual(audit.classify(FIXTURE[4].completion), "unknown_evidence")

    def test_extra_ignored(self):
        parsed = audit.dspy.JSONAdapter().parse(Result, FIXTURE[5].completion)
        self.assertEqual(parsed, {"label": "reject", "evidence_id": "E1"})
        self.assertEqual(audit.classify(FIXTURE[5].completion), "accepted")

    def test_repair_is_supported(self):
        self.assertEqual(audit.classify("{label: 'accept', evidence_id: 'E1'}"), "accepted")

    def test_determinism_and_partition(self):
        first = audit.audit(reversed(FIXTURE))
        self.assertEqual(first, audit.audit(FIXTURE))
        self.assertEqual(audit.render(), audit.render())
        self.assertEqual(tuple(first), audit.CATEGORIES)
        self.assertEqual([v["total"] for v in first.values()], [2, 1, 1, 1, 1])
        ids = [i for v in first.values() for i in v["case_ids"]]
        self.assertEqual(sorted(ids), list("abcdef"))
        self.assertEqual(len(ids), len(set(ids)))
        for value in first.values():
            self.assertEqual(value["case_ids"], sorted(value["case_ids"]))
        self.assertEqual(first["accepted"]["case_ids"], ["a", "f"])

    def test_invalid_batches_never_parse(self):
        for batch in ((FIXTURE[0], FIXTURE[0]),
                      (FIXTURE[0], Case("x", "é" * 2049)),
                      (Case("x", "\ud800"),), (Case("", "{}"),),
                      (Case("x", []),)):
            with patch.object(audit.dspy.JSONAdapter, "parse") as parser:
                with self.assertRaises(BatchAborted):
                    audit.audit(batch)
                parser.assert_not_called()
        with patch.object(audit, "classify", return_value="accepted"):
            self.assertEqual(audit.audit([Case("x", "é" * 2048)])["accepted"]["total"], 1)

    def test_unknown_exception_aborts_without_text(self):
        with patch.object(audit.dspy.JSONAdapter, "parse", side_effect=RuntimeError("synthetic raw")):
            with self.assertRaises(BatchAborted) as caught:
                audit.audit(FIXTURE)
        self.assertNotIn("synthetic raw", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
