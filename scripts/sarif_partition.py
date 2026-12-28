#!/usr/bin/env python3
"""Lossless per-image SARIF preparation; never upload an unvalidated partial batch.

GitHub displays up to 5,000 results/run and accepts gzip files up to 10 MB:
https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support

Always emit the same two category slots by default (including empty runs) so fewer
findings in a subsequent scan do not leave a stale shard. Keep the category
namespace and slot count stable. Removal of whole images or replacement of
historical scanner categories is a separate, explicit reconciliation operation.
"""

import argparse
import collections
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile


MAX_RESULTS = 5000
MAX_GZIP_BYTES = 10_000_000  # conservative decimal interpretation of 10 MB
DEFAULT_SHARD_COUNT = 2


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError(f"non-standard JSON constant: {value}")


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _validate_header(doc):
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        raise ValueError("expected SARIF 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or len(runs) != 1 or not isinstance(runs[0], dict):
        raise ValueError("expected exactly one run from one scanner and image")
    run = runs[0]
    if "inlineExternalProperties" in doc or "externalPropertyFileReferences" in run:
        raise ValueError("external SARIF properties are not supported")
    return run


def _validate_tool(run):
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    if not isinstance(driver, dict) or not isinstance(driver.get("name"), str) or not driver["name"]:
        raise ValueError("missing SARIF tool.driver.name")
    rules = driver.get("rules", [])
    extensions = tool.get("extensions", [])
    if not isinstance(rules, list) or len(rules) > 25000 or not isinstance(extensions, list) or len(extensions) > 100:
        raise ValueError("invalid or oversized rule/extension metadata")
    if not all(isinstance(rule, dict) and isinstance(rule.get("id"), str) and rule["id"] for rule in rules):
        raise ValueError("invalid rule metadata")
    return rules


def _validate_invocations(run):
    invocations = run.get("invocations", [])
    if not isinstance(invocations, list) or not all(isinstance(item, dict) for item in invocations):
        raise ValueError("invalid scanner invocation metadata")
    if any(item.get("executionSuccessful") is not True for item in invocations):
        raise ValueError("scanner invocation not successful; cannot publish a partial scan")


def _validate_result(result, rules):
    if not isinstance(result, dict):
        raise ValueError("invalid result object")
    message = result.get("message")
    if not isinstance(message, dict) or not any(isinstance(message.get(key), str) and message[key] for key in ("text", "markdown", "id")):
        raise ValueError("result is missing its message")
    rule_id = result.get("ruleId")
    if not isinstance(rule_id, str) or not rule_id:
        raise ValueError("result is missing its ruleId")
    index = result.get("ruleIndex")
    if index is not None and (type(index) is not int or index < 0 or index >= len(rules) or rules[index]["id"] != rule_id):
        raise ValueError("invalid result ruleIndex")
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations or not all(isinstance(location, dict) for location in locations):
        raise ValueError("result is missing valid locations")
    if len(locations) > 100:
        raise ValueError("result has more than 100 locations (GitHub would truncate)")


def validate_sarif(doc):
    run = _validate_header(doc)
    rules = _validate_tool(run)
    _validate_invocations(run)
    results = run.get("results")
    if not isinstance(results, list):
        raise ValueError("missing/non-list results; cannot treat failed scan as clean")
    for result in results:
        _validate_result(result, rules)
    automation = run.get("automationDetails", {})
    if not isinstance(automation, dict) or ("id" in automation and not isinstance(automation["id"], str)):
        raise ValueError("invalid automationDetails")
    return doc


def parse_sarif(raw):
    return validate_sarif(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant))


def load_sarif(path):
    """Internal file reader for trusted paths; CLI paths are fixed, not user supplied."""
    return parse_sarif(Path(path).read_bytes())


def category_prefix(scanner, image):
    if not isinstance(scanner, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", scanner):
        raise ValueError("scanner must be a stable lowercase identifier")
    if not isinstance(image, str) or not image or any(ord(char) < 32 for char in image):
        raise ValueError("image must be a non-empty reference without control characters")
    # The Grype inventory slot is upgraded in-place, not retired. Reuse its
    # established GitHub category for both active scanners so old findings
    # can be reconciled by normal ingestion. Reports still name the actual
    # newly scanned image and its verified immutable digest. Archived
    # Dockhand is not remapped.
    slot = ("anchore/grype:v0.115.0"
            if scanner in ("trivy", "grype") and image == "anchore/grype:v0.124.0"
            else image)
    image_hash = hashlib.sha256(slot.encode("utf-8")).hexdigest()
    slug = re.sub(r"[^a-z0-9]+", "-", slot.lower()).strip("-")[:48] or "image"
    return f"docker-security-v1/{scanner}/{slug}-{image_hash[:24]}"


def shard_index(result, shard_count=DEFAULT_SHARD_COUNT):
    # Stable on ordering and on changes to message, severity, and scan timestamps.
    # A changed fingerprint/location naturally represents a different occurrence.
    identity = {key: result[key] for key in ("ruleId", "locations", "fingerprints", "partialFingerprints") if key in result}
    return int.from_bytes(hashlib.sha256(canonical(identity)).digest()[:8], "big") % shard_count


def _new_output(output_dir):
    if output_dir.exists() or output_dir.is_symlink():
        raise ValueError("output must not already exist; use a new directory")


def _group_results(run, scanner, image, dockhand_images):
    driver_name = run["tool"]["driver"]["name"]
    if driver_name.lower() != scanner and not (scanner == "grype" and driver_name.lower() == "anchore grype"):
        raise ValueError(f"scanner identifier {scanner!r} does not match SARIF tool {driver_name!r}")
    if not dockhand_images:
        category_prefix(scanner, image)
        return {image: run["results"]}
    if scanner != "dockhand":
        raise ValueError("Dockhand grouping is only valid for Dockhand")
    groups = {}
    for result in run["results"]:
        props = result.get("properties")
        name = props.get("imageName") if isinstance(props, dict) else None
        category_prefix(scanner, name)
        groups.setdefault(name, []).append(result)
    if not groups:
        raise ValueError("empty aggregate has no known image inventory; use explicit --image")
    return groups


def _result_hashes(results):
    return collections.Counter(hashlib.sha256(canonical(result)).hexdigest() for result in results)


def _write_shard(stage, filename, category, template, bucket, name):
    if len(bucket) > MAX_RESULTS:
        prefix, slot = category.rsplit("/shard-", 1)
        raise ValueError(f"{prefix} slot {int(slot)}: {len(bucket)} results exceeds {MAX_RESULTS}; no files published")
    bucket.sort(key=canonical)
    child = copy.deepcopy(template)
    child_run = child["runs"][0]
    child_run["results"] = bucket
    child_run.setdefault("automationDetails", {})["id"] = category + "/"
    payload = canonical(child) + b"\n"
    compressed_size = len(gzip.compress(payload, compresslevel=6, mtime=0))
    if compressed_size > MAX_GZIP_BYTES:
        raise ValueError(f"{category}: gzip payload {compressed_size} exceeds {MAX_GZIP_BYTES}; no files published")
    path = stage / filename
    path.write_bytes(payload)
    checked = load_sarif(path)
    row = {"path": filename, "category": category, "image": name,
           "result_count": len(bucket), "gzip_bytes": compressed_size,
           "sha256": hashlib.sha256(payload).hexdigest()}
    return row, _result_hashes(checked["runs"][0]["results"])


def _write_shards(stage, template, groups, scanner, dockhand_images, shard_count):
    actual = collections.Counter()
    uploads = []
    for group_number, (name, results) in enumerate(sorted(groups.items())):
        prefix = category_prefix(scanner, name)
        buckets = [[] for _ in range(shard_count)]
        for result in results:
            buckets[shard_index(result, shard_count)].append(result)
        for slot, bucket in enumerate(buckets):
            category = f"{prefix}/shard-{slot:02d}"
            filename = f"image-{group_number:03d}-shard-{slot:02d}.sarif" if dockhand_images else f"shard-{slot:02d}.sarif"
            row, hashes = _write_shard(stage, filename, category, template, bucket, name)
            uploads.append(row)
            actual.update(hashes)
    return uploads, actual


def _stage_and_publish(doc, output_dir, groups, scanner, dockhand_images, shard_count):
    run = doc["runs"][0]
    template = copy.deepcopy(doc)
    template["runs"][0]["results"] = []
    input_count = len(run["results"])
    expected = _result_hashes(run["results"])
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".sarif-partition-", dir=output_dir.parent))
    try:
        uploads, actual = _write_shards(stage, template, groups, scanner, dockhand_images, shard_count)
        output_count = sum(row["result_count"] for row in uploads)
        if actual != expected or output_count != input_count:
            raise ValueError("partition verification failed: results differ from input")
        manifest = {"version": 1, "scanner": scanner, "tool": run["tool"]["driver"]["name"],
                    "original_automation_id": run.get("automationDetails", {}).get("id"),
                    "input_result_count": input_count, "output_result_count": output_count,
                    "shards_per_image": shard_count, "uploads": uploads}
        (stage / "manifest.json").write_bytes(canonical(manifest) + b"\n")
        _new_output(output_dir)
        os.rename(stage, output_dir)
        return manifest
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def partition(input_path, output_dir, scanner, image=None, dockhand_images=False, shard_count=DEFAULT_SHARD_COUNT):
    """Trusted internal API. The CLI never accepts arbitrary file paths."""
    input_path, output_dir = Path(input_path), Path(output_dir)
    if type(shard_count) is not int or not 1 <= shard_count <= 64:
        raise ValueError("shard count must be an integer from 1 to 64; keep it stable between scans")
    _new_output(output_dir)
    if dockhand_images == (image is not None):
        raise ValueError("select either one image or Dockhand image grouping")
    doc = load_sarif(input_path)
    groups = _group_results(doc["runs"][0], scanner, image, dockhand_images)
    return _stage_and_publish(doc, output_dir, groups, scanner, dockhand_images, shard_count)


def _fixed_path(relative, *, input_file):
    """Resolve only the predefined workspace path; refuse symlink ancestors."""
    root = Path.cwd().resolve()
    path = root / relative
    for part in (path, *path.parents):
        if part == root:
            break
        if part.is_symlink():
            raise ValueError("symlinks are not allowed in scanner paths")
    if not path.resolve().is_relative_to(root):
        raise ValueError("scanner path is outside the working directory")
    if input_file and not path.is_file():
        raise ValueError("expected scanner SARIF file does not exist")
    if not input_file and not path.parent.is_dir():
        raise ValueError("expected scanner results directory does not exist")
    return path


def _workflow_paths(scanner):
    # Scanner value selects a literal pair; it never becomes a path component.
    if scanner == "trivy":
        return _fixed_path(Path("results/trivy.sarif"), input_file=True), _fixed_path(Path("results/trivy-shards"), input_file=False)
    if scanner == "grype":
        return _fixed_path(Path("results/grype.sarif"), input_file=True), _fixed_path(Path("results/grype-shards"), input_file=False)
    if scanner == "dockhand":
        return _fixed_path(Path("vulnerabilities-local-2026-08-02.sarif"), input_file=True), _fixed_path(Path("results/dockhand-shards"), input_file=False)
    raise ValueError("unknown scanner")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner", required=True, choices=("trivy", "grype", "dockhand"))
    parser.add_argument("--shards", type=int, default=DEFAULT_SHARD_COUNT, help="fixed slots per image; max 5000 results per slot, do not reduce without explicit retirement of stale categories")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--image")
    group.add_argument("--dockhand-images", action="store_true")
    args = parser.parse_args(argv)
    try:
        input_path, output_dir = _workflow_paths(args.scanner)
        manifest = partition(input_path, output_dir, args.scanner, args.image, args.dockhand_images, args.shards)
    except (OSError, ValueError) as exc:
        print(f"SARIF partition failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(manifest, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
