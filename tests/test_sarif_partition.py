import collections
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

from scripts import sarif_partition as sp


def result(index):
    return {
        "ruleId": "CVE-fixture", "ruleIndex": 0, "level": "warning",
        "message": {"text": "test vulnerability"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"image/pkg{index}"}}}],
        "partialFingerprints": {"package": str(index)},
        "properties": {"opaque": ["must", "survive"]},
    }


def sarif(results, scanner="Trivy"):
    return {
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "properties": {"root": True},
        "runs": [{
            "tool": {"driver": {"name": scanner, "version": "fixture",
                                "rules": [{"id": "CVE-fixture", "properties": {"tags": ["security"]}}]}},
            "automationDetails": {"id": "source/id/", "guid": "00000000-0000-0000-0000-000000000001"},
            "properties": {"run": True}, "results": results,
        }],
    }


class SARIFPartition(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src = self.root / "source.sarif"
        self.out = self.root / "out"

    def write(self, doc):
        self.src.write_text(json.dumps(doc), encoding="utf-8")

    def partition(self, **kwargs):
        return sp.partition(self.src, self.out, "trivy", "ghcr.io/a/b:latest", **kwargs)

    def verify(self, manifest, original):
        self.assertEqual(len(manifest["uploads"]), manifest["shards_per_image"])
        self.assertEqual(json.loads((self.out / "manifest.json").read_text()), manifest)
        all_results = []
        seen = set()
        for item in manifest["uploads"]:
            path = self.out / item["path"]
            payload = path.read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), item["sha256"])
            data = json.loads(payload)
            run = data["runs"][0]
            self.assertEqual(run["automationDetails"]["id"], item["category"] + "/")
            self.assertNotIn(item["category"], seen)
            seen.add(item["category"])
            self.assertLessEqual(len(run["results"]), sp.MAX_RESULTS)
            self.assertLessEqual(item["gzip_bytes"], sp.MAX_GZIP_BYTES)
            self.assertEqual(len(run["results"]), item["result_count"])
            all_results += run["results"]
            # Compare entire SARIF document except the two intentionally replaced fields.
            run["results"] = original["runs"][0]["results"]
            run["automationDetails"]["id"] = original["runs"][0]["automationDetails"]["id"]
            self.assertEqual(data, original)
        self.assertEqual(collections.Counter(map(sp.canonical, all_results)),
                         collections.Counter(map(sp.canonical, original["runs"][0]["results"])))
        self.assertEqual(manifest["input_result_count"], len(all_results))
        self.assertEqual(manifest["output_result_count"], len(all_results))

    def test_lossless_and_fixed_category_slots(self):
        original = sarif([result(i) for i in range(6000)] + [result(30), result(30)])
        self.write(original)
        self.verify(self.partition(), original)

    def test_exact_display_limit_and_overflow_fails(self):
        self.write(sarif([result(i) for i in range(5000)]))
        exact = self.partition(shard_count=1)
        self.assertEqual(exact["uploads"][0]["result_count"], 5000)
        self.out = self.root / "overflow"
        self.write(sarif([result(i) for i in range(5001)]))
        with self.assertRaisesRegex(ValueError, "exceeds 5000"):
            self.partition(shard_count=1)
        self.assertFalse(self.out.exists())

    def test_skewed_overflow_after_first_slot_removes_staging(self):
        value = next(result(i) for i in range(100) if sp.shard_index(result(i)) == 1)
        self.write(sarif([value] * 5001))
        with self.assertRaisesRegex(ValueError, "slot 1"):
            self.partition()
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.root.iterdir()), [self.src])

    def test_empty_shards_clear_previous_slots(self):
        self.write(sarif([result(1)]))
        first = self.partition()
        self.out = self.root / "empty"
        original = sarif([])
        self.write(original)
        manifest = self.partition()
        self.verify(manifest, original)
        self.assertEqual([x["category"] for x in first["uploads"]],
                         [x["category"] for x in manifest["uploads"]])
        self.assertEqual([x["result_count"] for x in manifest["uploads"]], [0, 0])

    def test_deterministic_order_and_distinct_image_names(self):
        original = sarif([result(i) for i in range(36)])
        self.write(original)
        first = self.partition()
        original["runs"][0]["results"].reverse()
        self.write(original)
        self.out = self.root / "reordered"
        self.assertEqual(first, self.partition())
        self.assertNotEqual(sp.category_prefix("trivy", "a/b"), sp.category_prefix("trivy", "a-b"))
        self.assertNotEqual(sp.category_prefix("grype", "a/b"), sp.category_prefix("trivy", "a/b"))

    def test_rejects_invalid_missing_or_failed_runs_without_partial_output(self):
        cases = []
        for mutation in (
            lambda d: d.update(version="2.0"),
            lambda d: d["runs"].append(copy.deepcopy(d["runs"][0])),
            lambda d: d["runs"][0].pop("results"),
            lambda d: d["runs"][0].update(invocations=[{"executionSuccessful": False}]),
            lambda d: d["runs"][0]["results"][0].pop("ruleId"),
            lambda d: d["runs"][0]["results"][0].update(ruleIndex=4),
            lambda d: d["runs"][0]["results"][0].update(message={}),
            lambda d: d["runs"][0]["results"][0].update(locations=[]),
            lambda d: d["runs"][0]["results"][0].update(locations=[{}] * 101),
            lambda d: d["runs"][0]["tool"]["driver"].update(name="Grype"),
        ):
            original = sarif([result(1)])
            mutation(original)
            cases.append(original)
        for i, doc in enumerate(cases):
            with self.subTest(case=i):
                self.write(doc)
                with self.assertRaises(ValueError):
                    self.partition()
                self.assertFalse(self.out.exists())
        self.src.write_text('{"version":"2.1.0","version":"2.0"}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            self.partition()

    def test_compressed_limit_and_existing_directory_fail_closed(self):
        self.write(sarif([result(1)]))
        with patch.object(sp, "MAX_GZIP_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "gzip payload"):
                self.partition()
        self.assertFalse(self.out.exists())
        self.out.mkdir()
        (self.out / "keep").write_text("unchanged")
        with self.assertRaisesRegex(ValueError, "already exist"):
            self.partition()
        self.assertEqual(list(self.out.iterdir()), [self.out / "keep"])

    def test_grype_uses_independent_category_and_keeps_metadata(self):
        original = sarif([result(1)], scanner="Grype")
        self.write(original)
        m = sp.partition(self.src, self.out, "grype", "docker.io/image:v1")
        self.assertTrue(all("/grype/" in item["category"] for item in m["uploads"]))
        self.verify(m, original)

    def _invoke_cli(self, *args):
        script = Path(sp.__file__).resolve()
        return subprocess.run([sys.executable, "-B", str(script), *args], cwd=self.root, capture_output=True, text=True)

    def test_cli_uses_only_fixed_workflow_paths(self):
        results = self.root / "results"
        results.mkdir()
        (results / "trivy.sarif").write_text(json.dumps(sarif([result(1)])))
        outcome = self._invoke_cli("--scanner", "trivy", "--image", "example/image:1")
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(json.loads(outcome.stdout)["input_result_count"], 1)
        self.assertTrue((results / "trivy-shards/manifest.json").is_file())

    def test_cli_rejects_arbitrary_input_output_and_scanner_paths(self):
        for args in [("../outside.sarif", "../outside", "--scanner", "trivy", "--image", "x"),
                     ("--scanner", "../../outside", "--image", "x"),
                     ("--scanner", "/tmp/outside", "--image", "x")]:
            with self.subTest(args=args):
                self.assertNotEqual(self._invoke_cli(*args).returncode, 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cli_rejects_symlink_source_parent_and_destination(self):
        results = self.root / "results"
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "trivy.sarif").write_text(json.dumps(sarif([result(1)])))
        results.symlink_to(outside, target_is_directory=True)
        args = ("--scanner", "trivy", "--image", "x")
        self.assertNotEqual(self._invoke_cli(*args).returncode, 0)
        results.unlink()
        results.mkdir()
        (results / "trivy.sarif").symlink_to(outside / "trivy.sarif")
        self.assertNotEqual(self._invoke_cli(*args).returncode, 0)
        (results / "trivy.sarif").unlink()
        (results / "trivy.sarif").write_text(json.dumps(sarif([result(1)])))
        (results / "trivy-shards").symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self._invoke_cli(*args).returncode, 0)
        self.assertEqual(list(outside.iterdir()), [outside / "trivy.sarif"])

    def test_historical_10714_dockhand_results_by_image(self):
        fixture = Path(__file__).resolve().parents[1] / "vulnerabilities-local-2026-08-02.sarif"
        if not fixture.is_file():
            self.skipTest("historical repository SARIF not in test checkout")
        original = sp.load_sarif(fixture)
        expected = collections.Counter(sp.canonical(r) for r in original["runs"][0]["results"])
        m = sp.partition(fixture, self.out, "dockhand", dockhand_images=True)
        self.assertEqual(m["input_result_count"], 10714)
        self.assertEqual(m["output_result_count"], 10714)
        self.assertEqual(len(m["uploads"]), 58)
        actual = collections.Counter()
        for item in m["uploads"]:
            run = sp.load_sarif(self.out / item["path"])["runs"][0]
            self.assertEqual(run["tool"], original["runs"][0]["tool"])
            self.assertLessEqual(item["result_count"], 5000)
            for entry in run["results"]:
                self.assertEqual(entry["properties"]["imageName"], item["image"])
                actual[sp.canonical(entry)] += 1
        self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
