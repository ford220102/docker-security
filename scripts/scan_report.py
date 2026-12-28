"""Keep every vulnerability from both scanners and reject incomplete reports."""
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
try:
    from .workspace_paths import fixed_path, artifact_paths
except ImportError:  # standalone CLI in GitHub Actions
    from workspace_paths import fixed_path, artifact_paths

SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")
SCANNERS = ("trivy", "grype")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def severity_of(value):
    value = str(value or "unknown").lower()
    return value if value in SEVERITIES else "unknown"


def findings_trivy(report):
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2 or not isinstance(report.get("Results"), list):
        raise ValueError("Invalid or incomplete Trivy JSON report")
    for target in report["Results"]:
        if not isinstance(target, dict) or (target.get("Vulnerabilities") is not None and not isinstance(target["Vulnerabilities"], list)):
            raise ValueError("Invalid Trivy target")
        for vuln in target.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict) or not vuln.get("VulnerabilityID"):
                raise ValueError("Invalid Trivy vulnerability")
            yield {"ruleId": vuln["VulnerabilityID"], "severity": severity_of(vuln.get("Severity")),
                   "message": vuln.get("Title") or vuln.get("Description") or "", "uri": vuln.get("PrimaryURL", ""),
                   "findings": [{"file": target.get("Target", ""), "line": 0}], "package": vuln.get("PkgName", ""),
                   "installedVersion": vuln.get("InstalledVersion", ""), "fixedVersion": vuln.get("FixedVersion", "")}


def _grype_match(match):
    if not isinstance(match, dict) or not isinstance(match.get("vulnerability"), dict) or not isinstance(match.get("artifact"), dict):
        raise ValueError("Invalid Grype match")
    v, a = match["vulnerability"], match["artifact"]
    if not v.get("id"):
        raise ValueError("Missing Grype vulnerability ID")
    fix = v.get("fix") or {}
    versions = fix.get("versions") or []
    if not isinstance(versions, list) or not all(isinstance(x, str) for x in versions):
        raise ValueError("Invalid Grype fix versions")
    locations = a.get("locations") or []
    return {"ruleId": v["id"], "severity": severity_of(v.get("severity")),
            "message": v.get("description") or "", "uri": v.get("dataSource", ""),
            "findings": [{"file": loc.get("path") or loc.get("accessPath") or "", "line": 0} for loc in locations],
            "package": a.get("name", ""), "installedVersion": a.get("version", ""),
            "fixedVersion": ", ".join(versions)}


def findings_grype(report):
    if not isinstance(report, dict) or not isinstance(report.get("matches"), list) or not isinstance(report.get("descriptor"), dict):
        raise ValueError("Invalid or incomplete Grype JSON report")
    if report["descriptor"].get("name", "").lower() != "grype":
        raise ValueError("Wrong Grype tool identity")
    if report.get("ignoredMatches"):
        raise ValueError("Grype report contains ignored matches; full scan required")
    for match in report["matches"]:
        yield _grype_match(match)


def normalize(report, image, scanner="trivy", digest=None):
    if scanner not in SCANNERS or not isinstance(image, str) or not image:
        raise ValueError("Unknown scan identity")
    if digest is not None and not DIGEST.fullmatch(digest):
        raise ValueError("Invalid immutable image digest")
    findings = list((findings_trivy if scanner == "trivy" else findings_grype)(report))
    summary = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        summary[finding["severity"]] += 1
    return {"image": image, "image_digest": digest, "scanner": scanner, "scanned_at": timestamp(),
            "scope": "all-reported-vulnerabilities", "results": findings, "summary": summary}


def validate(scan, require_digest=False):
    if not isinstance(scan, dict) or scan.get("scanner") not in SCANNERS or not scan.get("image") or not scan.get("scanned_at"):
        raise ValueError("Invalid scan identity")
    results = scan.get("results")
    summary = scan.get("summary")
    if not isinstance(results, list) or not isinstance(summary, dict) or set(summary) != set(SEVERITIES):
        raise ValueError("Invalid scan summary or findings")
    if any(type(n) is not int or n < 0 for n in summary.values()):
        raise ValueError("Invalid scan counters")
    recalculated = dict.fromkeys(SEVERITIES, 0)
    for result in results:
        if not isinstance(result, dict) or not result.get("ruleId") or result.get("severity") not in recalculated:
            raise ValueError("Invalid result identity/severity")
        recalculated[result["severity"]] += 1
    if recalculated != summary:
        raise ValueError("Scan summary mismatch")
    if require_digest and (not isinstance(scan.get("image_digest"), str) or not DIGEST.fullmatch(scan["image_digest"])):
        raise ValueError("Missing immutable image digest")
    return scan


def merge(paths, expected, expected_images=None):
    scans = [validate(read_json(p), require_digest=expected_images is not None) for p in paths]
    pairs = [(r["image"], r["scanner"]) for r in scans]
    if len(scans) != expected or len(set(pairs)) != expected:
        raise ValueError(f"Incomplete or duplicate scan artifacts: expected {expected}, received {len(scans)} ({len(set(pairs))} unique)")
    if expected_images is not None:
        if len(expected_images) != len(set(expected_images)) or set(pairs) != {(image, scanner) for image in expected_images for scanner in SCANNERS}:
            raise ValueError("Scan matrix differs from the expected image/scanner set")
        for image in expected_images:
            if len({r["image_digest"] for r in scans if r["image"] == image}) != 1:
                raise ValueError(f"Scanner image digest mismatch: {image}")
    images = sorted(scans, key=lambda x: (x["image"], x["scanner"]))
    return {"version": "2.0.0", "timestamp": timestamp(), "images_scanned": len({s['image'] for s in images}),
            "scan_count": len(images), "images": images}


def sql_string(value):
    return "'" + str(value).replace("'", "''") + "'"


def _sql_catalog(values):
    """Use each literal once and reference it by an integer foreign key."""
    unique = sorted(set(values))
    lookup = {value: index for index, value in enumerate(unique)}
    rows = [f"({lookup[value]}, {sql_string(value)})" for value in unique]
    return lookup, ",\n  ".join(rows)


def _sql_scan_values(scan, image_ids, scanner_ids, timestamp_ids):
    summary = scan["summary"]
    values = [image_ids[scan["image"]], scanner_ids[scan["scanner"]], timestamp_ids[scan["scanned_at"]],
              *[summary.get(key, 0) for key in SEVERITIES],
              sql_string(json.dumps(scan["results"], separators=(",", ":")))]
    return "(" + ", ".join(map(str, values)) + ")"


def sql_report(merged):
    """Generate a portable SQLite statement with normalized shared literals.

    CTEs are query-local; no schema alteration, temporary table or data deletion.
    The destination still receives the identical full scan rows.
    """
    scans = merged["images"]
    notes = ["-- Auto-generated from complete scanner results; no ignored unfixed vulnerabilities",
             "-- Environment: local (id=1); import only after review",
             f"-- Images scanned: {merged['images_scanned']}; scan records: {len(scans)}"]
    if not scans:
        return "\n".join(notes) + "\n"
    image_ids, images = _sql_catalog(scan["image"] for scan in scans)
    scanner_ids, scanners = _sql_catalog(scan["scanner"] for scan in scans)
    timestamp_ids, timestamps = _sql_catalog(scan["scanned_at"] for scan in scans)
    records = ",\n  ".join(_sql_scan_values(scan, image_ids, scanner_ids, timestamp_ids) for scan in scans)
    return "\n".join(notes) + f"""
WITH
  images(id, value) AS (VALUES
  {images}),
  scanners(id, value) AS (VALUES
  {scanners}),
  scan_times(id, value) AS (VALUES
  {timestamps}),
  scans(image_key, scanner_key, time_key, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities) AS (VALUES
  {records})
INSERT INTO vulnerability_scans (environment_id, image_id, image_name, scanner, scanned_at, scan_duration, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities, error, created_at)
SELECT 1, images.value, images.value, scanners.value, scan_times.value, 0, scans.critical_count, scans.high_count, scans.medium_count, scans.low_count, scans.negligible_count, scans.unknown_count, scans.vulnerabilities, NULL, scan_times.value
FROM scans JOIN images ON scans.image_key = images.id
JOIN scanners ON scans.scanner_key = scanners.id
JOIN scan_times ON scans.time_key = scan_times.id;
"""


def expected_images():
    images = read_json(fixed_path("scripts/images.json", kind="input"))
    if (not isinstance(images, list) or len(images) != 27
            or not all(isinstance(image, str) and image for image in images)
            or len(set(images)) != len(images)):
        raise ValueError("Invalid expected image inventory")
    return images


def _normalize_cli(args):
    # Image and digest are metadata only; never use either as a file path.
    if args.image not in expected_images():
        raise ValueError("Image is not in the expected scan matrix")
    if args.scanner == "trivy":
        source = fixed_path("results/trivy.json", kind="input")
        target = fixed_path("results/scan-results-trivy.json", kind="output")
    else:
        source = fixed_path("results/grype.json", kind="input")
        target = fixed_path("results/scan-results-grype.json", kind="output")
    write_json(target, normalize(read_json(source), args.image, args.scanner, args.digest))


def _merge_cli():
    images = expected_images()
    root = fixed_path("scan-results", kind="directory")
    output = fixed_path("merged-scans.json", kind="output")
    sql = fixed_path("dockhand-import.sql", kind="output")
    merged = merge(artifact_paths(root, "scan-results-*.json"), len(images) * len(SCANNERS), images)
    # Calculate both results before publishing either.
    sql_text = sql_report(merged)
    write_json(output, merged)
    sql.write_text(sql_text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("normalize")
    p.add_argument("--image", required=True)
    p.add_argument("--scanner", choices=SCANNERS, required=True)
    p.add_argument("--digest", required=True)
    sub.add_parser("merge")
    args = parser.parse_args()
    if args.cmd == "normalize":
        _normalize_cli(args)
    else:
        _merge_cli()


if __name__ == "__main__":
    main()
