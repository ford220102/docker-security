"""Preserve Trivy's actual severity and reject incomplete scan reports."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")

def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

def normalize(report, image):
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ValueError("Invalid Trivy JSON report")
    if "Results" not in report or not isinstance(report["Results"], list):
        raise ValueError("Trivy report has no Results array")
    summary = dict.fromkeys(SEVERITIES, 0)
    findings = []
    for target in report["Results"]:
        for vuln in target.get("Vulnerabilities") or []:
            severity = str(vuln.get("Severity", "UNKNOWN")).lower()
            if severity not in summary:
                severity = "unknown"
            summary[severity] += 1
            findings.append({
                "ruleId": vuln.get("VulnerabilityID", ""),
                "severity": severity,
                "message": vuln.get("Title") or vuln.get("Description") or "",
                "uri": vuln.get("PrimaryURL", ""),
                "findings": [{"file": target.get("Target", ""), "line": 0}],
                "package": vuln.get("PkgName", ""),
                "installedVersion": vuln.get("InstalledVersion", ""),
                "fixedVersion": vuln.get("FixedVersion", ""),
            })
    return {"image": image, "scanner": "trivy", "scanned_at": timestamp(),
            "scope": "fixable-vulnerabilities", "results": findings, "summary": summary}

def merge(paths, expected):
    images = [read_json(p) for p in paths]
    names = {x["image"] for x in images}
    if len(images) != expected or len(names) != expected:
        raise ValueError(f"Incomplete or duplicate scan artifacts: expected {expected}, received {len(images)} ({len(names)} unique)")
    for x in images:
        if not x.get("scanned_at") or sum(x["summary"].values()) != len(x["results"]):
            raise ValueError("Invalid scan summary or timestamp")
    return {"version": "1.2.0", "timestamp": timestamp(), "images_scanned": len(images), "images": images}

def sql_string(value):
    return "'" + str(value).replace("'", "''") + "'"

def sql_report(merged):
    lines = ["-- Auto-generated from complete Trivy scans (fixable vulnerabilities only)",
             "-- Environment: local (id=1)",
             f"-- Images scanned: {merged['images_scanned']}"]
    for scan in merged["images"]:
        s = scan["summary"]
        vals = [1, sql_string(scan["image"]), sql_string(scan["image"]),
                sql_string(scan["scanner"]), sql_string(scan["scanned_at"]), 0,
                *[s.get(k, 0) for k in SEVERITIES],
                sql_string(json.dumps(scan["results"], separators=(",", ":"))),
                "NULL", sql_string(scan["scanned_at"])]
        lines.append("INSERT INTO vulnerability_scans (environment_id, image_id, image_name, scanner, scanned_at, scan_duration, critical_count, high_count, medium_count, low_count, negligible_count, unknown_count, vulnerabilities, error, created_at) VALUES (" + ", ".join(map(str, vals)) + ");")
    return "\n".join(lines) + "\n"

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("normalize")
    p.add_argument("input")
    p.add_argument("image")
    p.add_argument("output")
    p = sub.add_parser("merge")
    p.add_argument("directory")
    p.add_argument("expected", type=int)
    p.add_argument("output")
    p.add_argument("sql")
    args = parser.parse_args()
    if args.cmd == "normalize":
        write_json(args.output, normalize(read_json(args.input), args.image))
    else:
        merged = merge(sorted(Path(args.directory).rglob("scan-results.json")), args.expected)
        write_json(args.output, merged)
        Path(args.sql).write_text(sql_report(merged), encoding="utf-8")

if __name__ == "__main__":
    main()
