import unittest
import tempfile
from pathlib import Path
from signal_directory import build_row, collect, csv_safe, detail_attributes, signal_requirement, sort_key, write_directory

def attrs(handle, signal=None, state="public_mode"):
    return {"handle": handle, "name": handle, "state": state, "offers_bounties": True,
            "submission_state": "open", "submission_requirements": {"signal_requirement": signal},
            "submission_eligibility": {"remaining_trial_reports": 987}}

class DirectoryTests(unittest.TestCase):
    def test_null_is_no_requirement(self):
        self.assertEqual(signal_requirement(attrs("a")), ("No requirement", None))
    def test_zero_not_no_requirement(self):
        self.assertEqual(signal_requirement(attrs("a", 0)), ("Required", 0.0))
    def test_missing_unknown(self):
        self.assertEqual(signal_requirement({}), ("Unknown", None))
    def test_private_excluded(self):
        self.assertIsNone(build_row(attrs("private", 0, "private_mode")))
        self.assertIsNone(build_row(attrs("public"), attrs("public", 0, "private_mode")))
    def test_sort(self):
        rows = [build_row(attrs("high"), attrs("high", 5)), build_row(attrs("unknown")),
                build_row(attrs("negative"), attrs("negative", -1)), build_row(attrs("off"), attrs("off"))]
        self.assertEqual([x["handle"] for x in sorted(rows, key=sort_key)], ["off", "negative", "high", "unknown"])
    def test_csv_formula(self):
        self.assertEqual(csv_safe("=1+1"), "'=1+1")
        self.assertEqual(csv_safe(-1.0), -1.0)
    def test_allowlisted_outputs(self):
        rows = [build_row(attrs("test"), attrs("test", 1.0))]
        with tempfile.TemporaryDirectory() as dest:
            write_directory(rows, 1, 0, Path(dest))
            for name in ("programs.csv", "README.md"):
                output = (Path(dest) / name).read_text()
                self.assertNotIn("remaining_trial_reports", output)
                self.assertNotIn("987", output)
    def test_live_unwrapped_details(self):
        a = attrs("koho", 1.0)
        self.assertEqual(detail_attributes({"id": "123", "type": "program", "attributes": a}), a)
        self.assertEqual(detail_attributes({"data": {"attributes": a}}), a)
        with self.assertRaises(ValueError):
            detail_attributes({"errors": []})

    def test_partial_failure(self):
        class FakeClient:
            def pages(self, path):
                return [{"attributes": attrs("ok")}, {"attributes": attrs("noaccess")},
                        {"attributes": attrs("private", 2, "private_mode")}]
            def get(self, url):
                if url.endswith("/ok"):
                    return {"data": {"attributes": attrs("ok", 1)}}
                raise RuntimeError("HackerOne HTTP 403")
        rows, total, failed = collect(FakeClient())
        self.assertEqual((total, failed), (2, 1))
        self.assertEqual([r["signal_status"] for r in rows], ["Required", "Unknown"])

if __name__ == "__main__":
    unittest.main()
