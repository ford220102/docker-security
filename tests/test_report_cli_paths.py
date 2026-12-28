"""CLI boundary regression: process entry points, no network/real Docker."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scripts.scan_report import normalize
from scripts.sarif_partition import partition

REPO = Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "a" * 64
TRIVY = {"SchemaVersion": 2, "Results": []}
GRYPE = {"descriptor": {"name": "grype"}, "matches": []}


class ReportCLIPaths(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root = base / "checkout"
        self.root.mkdir()
        (self.root / "scripts").mkdir()
        (self.root / "results").mkdir()
        (self.root / "scan-results").mkdir()
        self.images = [f"example/image-{i}:1" for i in range(27)]
        self.inventory = self.root / "scripts/images.json"
        self.inventory.write_text(json.dumps(self.images))
        self.outside = base / "outside.json"
        self.outside.write_text(json.dumps(TRIVY))
        self.old = self.outside.read_bytes()
        (self.root / "results/trivy.json").write_text(json.dumps(TRIVY))
        (self.root / "results/grype.json").write_text(json.dumps(GRYPE))

    def invoke(self, script, *args, success):
        p = subprocess.run([sys.executable, "-B", str(REPO / "scripts" / script), *args],
                           cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode == 0, success, p.stdout + p.stderr)
        self.assertEqual(self.outside.read_bytes(), self.old)
        return p

    def norm(self, *args, success):
        return self.invoke("scan_report.py", "normalize", "--image", self.images[0],
                           "--scanner", "trivy", "--digest", DIGEST, *args, success=success)

    def test_normalize_both_fixed_scanners(self):
        self.norm(success=True)
        self.invoke("scan_report.py", "normalize", "--image", self.images[0],
                    "--scanner", "grype", "--digest", DIGEST, success=True)
        for scanner in ("trivy", "grype"):
            data = json.loads((self.root / f"results/scan-results-{scanner}.json").read_text())
            self.assertEqual((data["image"], data["scanner"], data["image_digest"]),
                             (self.images[0], scanner, DIGEST))

    def test_old_path_arguments_rejected(self):
        for args in (("normalize", "../outside.json", self.images[0], "../outside.json",
                      "--scanner", "trivy", "--digest", DIGEST),
                     ("merge", str(self.root / "scan-results"), "54",
                      str(self.outside), str(self.outside), "--expected-images", str(self.outside))):
            self.invoke("scan_report.py", *args, success=False)
        self.invoke("upload_sarif.py", "scan-results", str(self.outside), str(self.outside),
                    "--check-only", success=False)
        self.invoke("scan_report.py", "normalize", "--image", "../../outside.json",
                    "--scanner", "trivy", "--digest", DIGEST, success=False)

    def test_normalize_input_output_and_inventory_links_rejected(self):
        src = self.root / "results/trivy.json"
        dst = self.root / "results/scan-results-trivy.json"
        for path in (src, self.inventory):
            original = path.read_bytes()
            path.unlink()
            path.symlink_to(self.outside)
            self.norm(success=False)
            path.unlink()
            path.write_bytes(original)
        dst.symlink_to(self.outside)
        self.norm(success=False)
        dst.unlink()
        os.link(self.outside, dst)
        self.norm(success=False)
        dst.unlink()
        # A symlink directory may not redirect otherwise fixed relative filenames.
        results = self.root / "results"
        moved = self.root.parent / "moved"
        results.rename(moved)
        results.symlink_to(moved, target_is_directory=True)
        self.norm(success=False)

    def build_matrix(self):
        root = self.root / "scan-results"
        for i, image in enumerate(self.images):
            child = root / str(i)
            child.mkdir()
            for scanner, report in (("trivy", TRIVY), ("grype", GRYPE)):
                (child / f"scan-results-{scanner}.json").write_text(
                    json.dumps(normalize(report, image, scanner, DIGEST)))
                src = child / f"{scanner}.sarif"
                src.write_text(json.dumps({"version": "2.1.0", "runs": [{
                    "tool": {"driver": {"name": scanner.title(), "rules": []}}, "results": []
                }]}))
                partition(src, child / f"{scanner}-shards", scanner, image)

    def test_merge_and_upload_full_fixed_matrix(self):
        self.build_matrix()
        self.invoke("scan_report.py", "merge", success=True)
        merged = json.loads((self.root / "merged-scans.json").read_text())
        self.assertEqual((merged["images_scanned"], merged["scan_count"]), (27, 54))
        self.assertEqual({row["image"] for row in merged["images"]}, set(self.images))
        self.assertTrue((self.root / "dockhand-import.sql").is_file())
        p = self.invoke("upload_sarif.py", "--check-only", success=True)
        self.assertIn("Validated 108 shards", p.stdout)
        self.assertFalse((self.root / "ingestion-receipt.json").exists())

    def test_merge_and_upload_reject_linked_artifacts_and_output(self):
        self.build_matrix()
        root = self.root / "scan-results"
        child = root / "0"
        report = child / "scan-results-trivy.json"
        original = report.read_bytes()
        report.unlink()
        report.symlink_to(self.outside)
        self.invoke("scan_report.py", "merge", success=False)
        self.invoke("upload_sarif.py", "--check-only", success=False)
        report.unlink()
        report.write_bytes(original)
        output = self.root / "dockhand-import.sql"
        output.symlink_to(self.outside)
        self.invoke("scan_report.py", "merge", success=False)
        self.assertFalse((self.root / "merged-scans.json").exists())
        output.unlink()
        (root / "outside-dir").symlink_to(self.root.parent, target_is_directory=True)
        self.invoke("scan_report.py", "merge", success=False)
        self.invoke("upload_sarif.py", "--check-only", success=False)


if __name__ == "__main__":
    unittest.main()
