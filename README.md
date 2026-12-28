# Docker Security

Defensive vulnerability reports for **27 public registry image references**, scanned with Trivy and Grype. Images are pulled on GitHub-hosted Linux runners only; containers are not started. The scanner releases are pinned to verified SHA-256 values from their official release assets, and the same immutable image digest is used for both scanners. All reported severities and vulnerabilities without fixes remain included.

## Run and coverage

- Push to `main`, manual **Actions → Vulnerability Scan → Run workflow**, or the daily scheduled run.
- 27 images × 2 scanners = 54 expected scan records; outputs must match the exact matrix and image digests. Nothing is published as complete if a scan, count or upload fails.
- The Grype target moves from v0.115.0 to v0.124.0 only at the qualified digest `sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77`. Its existing two SARIF category slots per scanner are retained so normal ingestion reconciles findings without deleting the old configuration. The report records the new tag and digest; the archived report and scanner binaries are unchanged.
- Raw JSON and SARIF, partition manifests and an ingestion receipt remain downloadable as workflow artifacts. A successful upload submission is not a successful ingestion; the reporting job waits for every shard to be accepted.
- SARIF uses two stable slots per image/scanner, including empty slots, each limited to 5,000 results and 10 MB compressed. Every original result stays in the raw report. Excess or invalid data fails closed; no severity filter hides unfixed findings.
- `merged-scans.json` and `dockhand-import.sql` are regenerated only after all fresh scan and ingestion checks pass. SQL is an export for review, not an instruction to apply it to a live database.

Historical Dockhand report `vulnerabilities-local-2026-08-02.sarif` (10,714 findings; 29 image references) is retained unchanged. `media-stack-desktop-3d:latest` and the bare local `sha256:31858291811926ca36b67d469fe26901e0af7ea46e4fb22ffd3c731705ee882c` were local historical references, not publicly resolvable registry targets; their current state is **NOT SCANNED**. The legacy `.sarif.gz` suffix does not make that historical file gzip-compressed. Do not treat archived analysis as fresh, or dismiss legacy alerts before comparing replacements. GitHub's old Dockhand/Grype + Trivy configurations are a separate historical reconciliation after verified new uploads.

## Safe SARIF preparation and SQL export

The CLI accepts only a scanner selection and image identity. Input and output paths are fixed inside the checkout; arbitrary paths, traversal and symlink paths are rejected. The hosted workflow prepares `results/trivy.sarif` or `results/grype.sarif`, and writes only the corresponding new shard directory under `results/`. Example: `python3 -B scripts/sarif_partition.py --scanner trivy --image example/image:1`. For the archived report, create an empty `results/` directory and use `--scanner dockhand --dockhand-images` for offline validation only, not a new scan.

The generated SQL uses query-local CTE catalogs and a single INSERT SELECT to preserve all rows without duplicating image, scanner and time literals. It does not change the target schema or remove rows. The regression tests execute the SQL in isolated in-memory SQLite.

The report and upload CLIs likewise accept no input, output, receipt or directory path arguments. The trusted 27-image inventory is read from the fixed `scripts/images.json`, fresh per-scanner raw JSON from `results/`, and downloaded artifacts from the fixed `scan-results/` directory. Symlink and hard-link files are rejected; the scanner and image flags are metadata rather than path names. Use `python3 -B scripts/scan_report.py normalize --scanner trivy --image <inventory-image> --digest <sha256:digest>`, `python3 -B scripts/scan_report.py merge`, and `python3 -B scripts/upload_sarif.py --check-only` in the matching workflow checkout.

## Local report tests (no Docker required)

```sh
python3 -B -m unittest discover -s tests -v
```

Dependabot is configured for daily GitHub Actions dependency proposals. Immutable action commit pins and release asset SHA-256 values must be reviewed when updated; dependency proposals are not automatic production installations. A repository-level paused Dependabot state may still require an owner-authorized resume or reviewed PR merge.
