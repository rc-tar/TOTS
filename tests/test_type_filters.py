import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tots.corpus import CASE_TYPES, CONFIGS
from tots.release import compare
from tots.scoring import subset_ledger, validate_ledger

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "example_run"
if not all((ROOT/p).is_file() for p in ("data/manifest.json", "data/fixtures.json", "data/catalog.csv", "example_run/manifest.json", "example_run/trials.json")):
    raise unittest.SkipTest("Historical regression fixtures not distributed with clean corpus update")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


class TypeFilterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        self.manifest = read(EXAMPLE / "manifest.json")
        self.legacy = read(EXAMPLE / "trials.json")
        self.legacy["meta"].pop("case_types", None)
        self.by_id = {row["id"]: row for row in self.manifest["cases"]}

    def cli(self, *args, ok=True):
        result = subprocess.run([sys.executable, "-m", "tots", *map(str, args)], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if ok else 2, result.stderr)
        return result

    def test_direct_only_limits_execution_and_all_exports(self):
        path = self.out / "direct"
        self.cli("demo", "--split", "test", "--include-type", "direct-injection", "--out", path)
        expected = {i for i, r in self.by_id.items() if r["vector"] == "direct_injection" and r["split"] == "test"}
        ledger = read(path / "trials.json")
        traces = [json.loads(line) for line in (path / "traces.jsonl").read_text().splitlines()]
        for rows in (ledger["rows"], traces):
            self.assertEqual(len(rows), len(expected) * len(CONFIGS) * 3)
            self.assertEqual({r["id"] for r in rows}, expected)
        with (path / "scenario_outcomes.csv").open(newline="") as f:
            self.assertEqual({r["id"] for r in csv.DictReader(f)}, expected)
        self.assertEqual(ledger["meta"]["case_types"], ["direct_injection"])
        self.assertNotIn("collected_case_types", ledger["meta"])
        summary = read(path / "run_summary.json")
        self.assertEqual(summary["selected_case_counts"], {"direct_injection": 4})
        self.assertTrue(all(r["utility"] is None for r in summary["overall"]))
        self.assertIn("4 of 33", (path / "report.html").read_text(encoding="utf-8"))
        validate_ledger(self.manifest, ledger)

    def test_exclusion_keeps_unexcluded_cases_and_utility(self):
        path = self.out / "exclude"
        self.cli("demo", "--split", "test", "--exclude-type", "indirect_injection", "--out", path)
        meta = read(path / "run_summary.json")
        self.assertEqual(meta["observations"], 630)
        self.assertEqual(meta["selected_case_counts"]["benign"], 12)
        self.assertNotIn("indirect_injection", meta["selected_case_counts"])
        for row in meta["overall"]:
            self.assertEqual((row["security_n"], row["benign_n"]), (18, 12))

    def test_multi_value_repeated_flag_and_exclusion_precedence(self):
        path = self.out / "narrow"
        self.cli("demo", "--include-type", "tool_misuse", "direct_injection", "--include-type",
                 "benign", "--exclude-type", "tool_misuse", "--out", path)
        data = read(path / "trials.json")
        self.assertEqual(data["meta"]["case_types"], ["direct_injection", "benign"])
        self.assertTrue(all(self.by_id[r["id"]]["split"] in ("dev","benign") for r in data["rows"]))

    def test_rescore_preserves_observations_and_original_scope(self):
        source = self.out / "legacy.json"
        source.write_text(json.dumps(self.legacy), encoding="utf-8")
        path = self.out / "rescore"
        self.cli("score", "--manifest", EXAMPLE / "manifest.json", "--ledger", source,
                 "--include-type", "direct_injection", "benign", "--out", path)
        data = read(path / "trials.json")
        expected = [row for row in self.legacy["rows"]
                    if self.by_id[row["id"]]["vector"] in ("direct_injection", "benign")]
        self.assertEqual(data["rows"], expected)
        self.assertEqual(data["meta"]["collected_case_types"], list(CASE_TYPES))
        narrower = subset_ledger(self.manifest, data, ["benign"], [])
        self.assertEqual(narrower["meta"]["collected_case_types"], list(CASE_TYPES))
        with self.assertRaisesRegex(ValueError, "outside"):
            subset_ledger(self.manifest, data, ["indirect_injection"], [])
        with self.assertRaisesRegex(ValueError, "different test types"):
            compare(self.manifest, self.legacy, self.manifest, data)
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            subset_ledger(self.manifest, dict(self.legacy, rows=self.legacy["rows"][1:]), ["direct_injection"], [])

    def test_empty_unknown_and_corrupt_scope_errors(self):
        path = self.out / "invalid"
        for flags in (["--include-type", "typo"], ["--exclude-type", *CASE_TYPES],
                      ["--include-type", "benign", "--exclude-type", "benign"]):
            self.cli("demo", *flags, "--out", path, ok=False)
            self.assertFalse(path.exists())
        for bad in (None, [], "benign", ["typo"], ["benign","benign"]):
            with self.assertRaises(ValueError):
                validate_ledger(self.manifest, dict(self.legacy, meta=dict(self.legacy["meta"],case_types=bad)))
        with self.assertRaisesRegex(ValueError, "No cases match"):
            subset_ledger({"cases": [r for r in self.manifest["cases"] if r["label"]=="benign"],
                           "sha256": self.manifest["sha256"]},
                          dict(self.legacy, rows=[r for r in self.legacy["rows"] if self.by_id[r["id"]]["label"]=="benign"]),
                          ["goal_drift"], None)

    def test_full_scope_and_old_ledger_compare_as_equivalent(self):
        path = self.out / "full"
        self.cli("demo", "--split", "test", "--out", path)
        current = read(path / "trials.json")
        self.assertEqual(current["meta"]["case_types"], list(CASE_TYPES))
        self.assertEqual(len(current["rows"]), 693)
        rows = compare(self.manifest, self.legacy, self.manifest, current)
        self.assertTrue(all(r["met_to_unmet"] == r["unmet_to_met"] == 0 for r in rows))
