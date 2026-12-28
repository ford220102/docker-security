import collections
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from scripts.scan_report import normalize, merge, sql_report, SEVERITIES

class Reports(unittest.TestCase):
    def sample(self):
        return {"SchemaVersion": 2, "Results": [{"Target": "test", "Vulnerabilities": [
            {"VulnerabilityID": f"CVE-test-{i}", "Severity": s.upper(), "Title": "A package's test"}
            for i, s in enumerate(SEVERITIES)]}]}

    def test_exact_severity_and_timestamp(self):
        r = normalize(self.sample(), "test/image:1")
        self.assertEqual(r["summary"], dict.fromkeys(SEVERITIES, 1))
        self.assertEqual(len(r["results"]), 6)
        self.assertTrue(r["scanned_at"].endswith("Z"))

    def test_empty_valid_and_missing_invalid(self):
        self.assertEqual(normalize({"SchemaVersion": 2, "Results": []}, "test")["results"], [])
        with self.assertRaises(ValueError):
            normalize({"SchemaVersion": 2}, "test")

    def test_incomplete_and_duplicate_reports(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "report.json"
            p.write_text(json.dumps(normalize(self.sample(), "test")))
            with self.assertRaises(ValueError):
                merge([p], 2)
            with self.assertRaises(ValueError):
                merge([p, p], 2)
            self.assertEqual(merge([p], 1)["images_scanned"], 1)

    def test_grype_preserves_all_severities_including_unfixed(self):
        report = {"descriptor": {"name": "grype"}, "matches": [
            {"vulnerability": {"id": f"CVE-test-{i}", "severity": s.title(), "fix": {"versions": []}},
             "artifact": {"name": "pkg", "version": "1", "locations": [{"path": "a"}]}}
            for i, s in enumerate(SEVERITIES)]}
        r = normalize(report, "image", "grype", "sha256:" + "a" * 64)
        self.assertEqual(r["summary"], dict.fromkeys(SEVERITIES, 1))
        self.assertEqual(len(r["results"]), 6)
        self.assertTrue(all(not v["fixedVersion"] for v in r["results"]))
        for invalid in ({}, {"descriptor": {"name": "wrong"}, "matches": []},
                        {**report, "ignoredMatches": [report["matches"][0]]}):
            with self.assertRaises(ValueError): normalize(invalid, "image", "grype")

    def test_full_matrix_and_same_digest_required(self):
        with tempfile.TemporaryDirectory() as d:
            p, q = Path(d)/"a.json", Path(d)/"b.json"
            digest = "sha256:" + "a" * 64
            t = normalize(self.sample(), "image", "trivy", digest)
            g = normalize({"descriptor":{"name":"grype"},"matches":[]}, "image", "grype", digest)
            p.write_text(json.dumps(t)); q.write_text(json.dumps(g))
            r=merge([p,q],2,["image"])
            self.assertEqual((r["images_scanned"],r["scan_count"]),(1,2))
            g["image_digest"] = "sha256:" + "b" * 64
            q.write_text(json.dumps(g))
            with self.assertRaises(ValueError): merge([p,q],2,["image"])
            g["image_digest"] = digest;g["image"] = "unexpected";q.write_text(json.dumps(g))
            with self.assertRaises(ValueError): merge([p,q],2,["image"])
            g["image"] = "image";g["summary"]["critical"] = 1;q.write_text(json.dumps(g))
            with self.assertRaises(ValueError): merge([p,q],2,["image"])

    def test_sql_escaping_and_counts(self):
        report = {"images_scanned": 1, "images": [normalize(self.sample(), "test/image:1")]}
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE vulnerability_scans (environment_id, image_id, image_name, scanner, scanned_at, scan_duration, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities, error, created_at)")
        db.executescript(sql_report(report))
        self.assertEqual(db.execute("SELECT critical_count, high_count, medium_count, low_count FROM vulnerability_scans").fetchone(), (1, 1, 1, 1))
        self.assertIn("package's test", json.loads(db.execute("SELECT vulnerabilities FROM vulnerability_scans").fetchone()[0])[0]["message"])

    def test_normalized_sql_preserves_all_rows_and_literals(self):
        shared_time = "2026-12-28T10:00:00Z"
        scans = []
        for image in ("one'--", "two", "three"):
            for scanner in ("trivy", "grype"):
                sample = normalize(self.sample(), image)
                sample.update(scanner=scanner, scanned_at=shared_time)
                scans.append(sample)
        report = {"images_scanned": 3, "images": scans}
        sql = sql_report(report)
        self.assertEqual(sql.count("'trivy'"), 1)
        self.assertEqual(sql.count("'grype'"), 1)
        self.assertEqual(sql.count("'2026-12-28T10:00:00Z'"), 1)
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE vulnerability_scans (environment_id, image_id, image_name, scanner, scanned_at, scan_duration, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities, error, created_at)")
        db.executescript(sql)
        rows = db.execute("SELECT * FROM vulnerability_scans ORDER BY image_id, scanner").fetchall()
        self.assertEqual(len(rows), len(scans))
        for row, scan in zip(rows, sorted(scans, key=lambda x: (x['image'], x['scanner'])), strict=True):
            self.assertEqual(row[:12], (1, scan['image'], scan['image'], scan['scanner'], shared_time, 0, *[scan['summary'][key] for key in SEVERITIES]))
            self.assertEqual(json.loads(row[12]), scan['results'])
            self.assertEqual(row[13:], (None, shared_time))


    def test_published_sql_matches_current_full_report(self):
        root = Path(__file__).resolve().parents[1]
        merged = json.loads((root / "merged-scans.json").read_text(encoding="utf-8"))
        schema = "CREATE TABLE vulnerability_scans (environment_id, image_id, image_name, scanner, scanned_at, scan_duration, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities, error, created_at)"

        def load_rows(sql):
            with sqlite3.connect(":memory:") as db:
                db.execute(schema)
                db.executescript(sql)
                return collections.Counter(db.execute("SELECT * FROM vulnerability_scans").fetchall())

        original = load_rows((root / "dockhand-import.sql").read_text(encoding="utf-8"))
        regenerated = load_rows(sql_report(merged))
        self.assertEqual(original, regenerated)
        self.assertEqual(sum(regenerated.values()), merged["scan_count"])


if __name__ == "__main__":
    unittest.main()
