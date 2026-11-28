import unittest

from opsguardian.domain.canonical import canonical_json, canonical_sha256, parse_json


class CanonicalJsonTests(unittest.TestCase):
    def test_intent_golden_bytes_and_digest(self):
        inputs = ['{"z":1,"a":"é"}', '{"a":"é","z":1}']
        for raw in inputs:
            with self.subTest(raw=raw):
                value = parse_json(raw.encode("utf-8"))
                self.assertEqual(canonical_json(value), inputs[1].encode("utf-8"))
                self.assertEqual(
                    canonical_sha256(value),
                    "fb64e573f7cde5b7efeda52ffc4bdd57572055b0b7e64a70172606c82c6c7eac",
                )

    def test_strict_json_rejects_ambiguous_or_malformed_input(self):
        for raw in (b'{"x":{"n":1,"n":2}}', b'"\\ud800"', b'NaN', b'1e999', b'"\xff"'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_json(raw)

    def test_hashed_values_reject_floats(self):
        with self.assertRaises(ValueError):
            canonical_json({"generation": 1.0})
