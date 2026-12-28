"""Upload every validated current scan shard, verify GitHub's ingestion status.

This is run only in the GitHub-hosted reporting job. It never dismisses alerts,
changes repository settings, or transmits an unvalidated/partial scan batch.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
try:
    from .sarif_partition import MAX_GZIP_BYTES, MAX_RESULTS, category_prefix, parse_sarif
    from .scan_report import merge, read_json, SCANNERS
except ImportError:  # standalone CLI in GitHub Actions
    from sarif_partition import MAX_GZIP_BYTES, MAX_RESULTS, category_prefix, parse_sarif
    from scan_report import merge, read_json, SCANNERS

UNSAFE_MANIFEST_PATH = "unsafe SARIF manifest path"


def _manifest_identity(manifest, path, expected, seen):
    rows = manifest["uploads"]
    scanner = manifest["scanner"]
    count = manifest["shards_per_image"]
    if count != 2 or len(rows) != count or len({row["image"] for row in rows}) != 1:
        raise ValueError(f"wrong shard configuration: {path}")
    image = rows[0]["image"]
    pair = (image, scanner)
    if pair not in expected or pair in seen:
        raise ValueError(f"duplicate or unknown manifest: {pair}")
    prefix = category_prefix(scanner, image)
    expected_categories = {f"{prefix}/shard-{i:02d}" for i in range(count)}
    if {row["category"] for row in rows} != expected_categories:
        raise ValueError("wrong shard category set")
    seen.add(pair)
    return pair


def _safe_shard_file(path, relative_name):
    relative = Path(relative_name)
    file = path.parent / relative
    if relative.is_absolute() or len(relative.parts) != 1 or relative.suffix != ".sarif":
        raise ValueError(UNSAFE_MANIFEST_PATH)
    if file.is_symlink() or file.resolve().parent != path.parent.resolve() or not file.is_file():
        raise ValueError(UNSAFE_MANIFEST_PATH)
    return file


def _validate_shard(path, row, tool, categories):
    file = _safe_shard_file(path, row["path"])
    raw = file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != row["sha256"]:
        raise ValueError("SARIF file changed")
    run = parse_sarif(raw)["runs"][0]
    category = row["category"]
    if run["automationDetails"]["id"] != category + "/" or category in categories:
        raise ValueError("wrong or duplicate SARIF automation identity")
    if run["tool"]["driver"]["name"] != tool:
        raise ValueError("SARIF tool changed")
    count = len(run["results"])
    compressed_size = len(gzip.compress(raw, compresslevel=6, mtime=0))
    if count != row["result_count"] or count > MAX_RESULTS or compressed_size > MAX_GZIP_BYTES or compressed_size != row["gzip_bytes"]:
        raise ValueError("SARIF count/size mismatch")
    categories.add(category)
    return file, category, count, tool, row["sha256"]


def _manifest_uploads(path, expected, seen, scans, categories):
    if path.is_symlink():
        raise ValueError(UNSAFE_MANIFEST_PATH)
    manifest = read_json(path)
    pair = _manifest_identity(manifest, path, expected, seen)
    uploads = [_validate_shard(path, row, manifest["tool"], categories) for row in manifest["uploads"]]
    total = sum(row[2] for row in uploads)
    if total != manifest["input_result_count"] or total != manifest["output_result_count"]:
        raise ValueError("incomplete SARIF manifest")
    if total != len(scans[pair]["results"]):
        raise ValueError(f"normalized and SARIF counts differ: {pair}")
    return uploads


def plan(root, expected_images):
    root = Path(root).resolve()
    expected = {(image, scanner) for image in expected_images for scanner in SCANNERS}
    paths = sorted(root.rglob("scan-results-*.json"))
    report = merge(paths, len(expected), expected_images)
    scans = {(row["image"], row["scanner"]): row for row in report["images"]}
    manifest_pairs = set()
    categories = set()
    uploads = []
    for path in sorted(root.rglob("manifest.json")):
        uploads.extend(_manifest_uploads(path, expected, manifest_pairs, scans, categories))
    if manifest_pairs != expected:
        raise ValueError(f"Incomplete SARIF matrix: missing {expected - manifest_pairs}")
    return uploads


def api(method,path,payload=None):
    args=['gh','api','--method',method,path]
    if payload is not None:args+=['--input','-']
    proc=subprocess.run(args,input=json.dumps(payload) if payload is not None else None,text=True,capture_output=True,timeout=60)
    if proc.returncode:
        raise RuntimeError(f'GitHub SARIF API {method} failed (rc {proc.returncode}): {proc.stderr.strip()[:500]}')
    return json.loads(proc.stdout)


def _save_receipt(out, sha, ref, receipt):
    out.write_text(json.dumps({"commit": sha, "ref": ref, "uploads": receipt}, indent=2) + "\n", encoding="utf-8")


def _prepare_uploads(uploads):
    """Freeze every validated file before sending even the first API request."""
    prepared = []
    for file, category, count, tool, expected_hash in uploads:
        raw = file.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_hash:
            raise ValueError("SARIF file changed after planning")
        encoded = base64.b64encode(gzip.compress(raw, compresslevel=6, mtime=0)).decode()
        prepared.append((category, count, tool, encoded))
    return prepared


def _submit_batch(uploads, repo, sha, ref, receipt, save):
    for category, count, tool, encoded in _prepare_uploads(uploads):
        payload = {"commit_sha": sha, "ref": ref, "sarif": encoded, "tool_name": tool}
        response = api("POST", f"repos/{repo}/code-scanning/sarifs", payload)
        sid = response.get("id")
        if not isinstance(sid, str) or not sid:
            raise ValueError("missing SARIF ingestion ID")
        receipt.append({"category": category, "id": sid, "result_count": count, "status": "submitted"})
        save()
        time.sleep(1)


def _poll_batch(repo, receipt, save):
    # A successful POST is not proof of GitHub ingestion.
    for retry in range(6):
        pending = [row for row in receipt if row["status"] != "complete"]
        if not pending:
            break
        if retry:
            time.sleep(15)
        for row in pending:
            response = api("GET", f"repos/{repo}/code-scanning/sarifs/{row['id']}")
            row["status"] = response.get("processing_status")
            row["errors"] = response.get("errors") or []
            save()
            if row["status"] == "failed" or row["errors"]:
                raise RuntimeError(f"SARIF ingestion failed for {row['category']}: {row['errors']}")
    if any(row["status"] != "complete" for row in receipt):
        raise RuntimeError("SARIF ingestion not confirmed for every shard")


def _parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("images")
    parser.add_argument("receipt")
    parser.add_argument("--check-only", action="store_true")
    return parser.parse_args()


def main():
    args = _parse_args()
    images = read_json(args.images)
    if not isinstance(images, list) or not all(isinstance(image, str) and image for image in images) or len(set(images)) != len(images):
        raise ValueError("invalid expected image inventory")
    uploads = plan(args.directory, images)
    print(f"Validated {len(uploads)} shards containing {sum(row[2] for row in uploads)} findings; no files omitted.")
    if args.check_only:
        return
    repo, sha, ref = (os.environ[key] for key in ("GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF"))
    if repo != "ford220102/docker-security" or ref != "refs/heads/main" or len(sha) != 40:
        raise ValueError("upload is restricted to this repository main ref")
    out = Path(args.receipt)
    receipt = []

    def save():
        _save_receipt(out, sha, ref, receipt)

    _submit_batch(uploads, repo, sha, ref, receipt, save)
    _poll_batch(repo, receipt, save)
    print("ALL SARIF INGESTED", len(receipt))


if __name__=='__main__':main()
