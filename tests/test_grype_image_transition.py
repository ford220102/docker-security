"""Regression coverage for the one qualified image replacement."""
import json
from pathlib import Path
import tempfile
import unittest

from scripts.sarif_partition import category_prefix, partition
from scripts.scan_report import normalize
from scripts.upload_sarif import plan

OLD = "anchore/grype:v0.115.0"
NEW = "anchore/grype:v0.124.0"
DIGEST = "sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77"


class GrypeImageTransition(unittest.TestCase):
    def test_inventory_and_stable_unique_categories(self):
        images = json.loads(Path("scripts/images.json").read_text())
        self.assertEqual(len(images), 27)
        self.assertEqual(len(set(images)), 27)
        self.assertNotIn(OLD, images)
        self.assertEqual(images.count(NEW), 1)
        self.assertIn("aquasec/trivy:0.71.2", images)
        for scanner in ("grype", "trivy"):
            self.assertEqual(category_prefix(scanner, OLD), category_prefix(scanner, NEW))
            self.assertEqual(len({category_prefix(scanner, image) for image in images}), 27)
            self.assertNotEqual(category_prefix(scanner, NEW), category_prefix(scanner, "anchore/grype:latest"))
        self.assertNotEqual(category_prefix("dockhand", OLD), category_prefix("dockhand", NEW))

    def test_real_identity_preserved_even_if_category_stays(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for scanner, tool, raw in (
                ("trivy", "Trivy", {"SchemaVersion": 2, "Results": []}),
                ("grype", "Grype", {"descriptor": {"name": "grype"}, "matches": []}),
            ):
                normalized = normalize(raw, NEW, scanner, DIGEST)
                self.assertEqual(normalized["image"], NEW)
                self.assertEqual(normalized["image_digest"], DIGEST)
                (root / f"scan-results-{scanner}.json").write_text(json.dumps(normalized))
                source = root / f"{scanner}.sarif"
                source.write_text(json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool}}, "results": []}]}))
                partition(source, root / f"{scanner}-shards", scanner, NEW)
            uploads = plan(root, [NEW])
            self.assertEqual(len(uploads), 4)
            self.assertEqual({row[1] for row in uploads}, {
                f"{category_prefix(scanner, OLD)}/shard-{n:02d}"
                for scanner in ("trivy", "grype") for n in range(2)
            })
            with self.assertRaises(ValueError):
                plan(root, [OLD, NEW])
