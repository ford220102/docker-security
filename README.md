# Docker Security

Defensive vulnerability reports for **27 public registry image references**, scanned with Trivy and Grype. Images are pulled on GitHub-hosted Linux runners only; containers are not started. The scanner releases are pinned to verified SHA-256 values from their official release assets, and the same immutable image digest is used for both scanners. All reported severities and vulnerabilities without fixes remain included.

## Run and coverage

- Push to `main`, manual **Actions → Vulnerability Scan → Run workflow**, or the daily scheduled run.
- 27 images × 2 scanners = 54 expected scan records; outputs must match the exact matrix and image digests. Nothing is published as complete if a scan, count or upload fails.
- Raw JSON and SARIF, partition manifests and an ingestion receipt remain downloadable as workflow artifacts. A successful upload submission is not a successful ingestion; the reporting job waits for every shard to be accepted.
- SARIF uses two stable slots per image/scanner, including empty slots, each limited to 5,000 results and 10 MB compressed. Every original result stays in the raw report. Excess or invalid data fails closed; no severity filter hides unfixed findings.
- `merged-scans.json` and `dockhand-import.sql` are regenerated only after all fresh scan and ingestion checks pass. SQL is an export for review, not an instruction to apply it to a live database.

Historical Dockhand report `vulnerabilities-local-2026-08-02.sarif` (10,714 findings; 29 image references) is retained unchanged. `media-stack-desktop-3d:latest` and the bare local `sha256:31858291811926ca36b67d469fe26901e0af7ea46e4fb22ffd3c731705ee882c` were local historical references, not publicly resolvable registry targets; their current state is **NOT SCANNED**. The legacy `.sarif.gz` suffix does not make that historical file gzip-compressed. Do not treat archived analysis as fresh, or dismiss legacy alerts before comparing replacements. GitHub's old Dockhand/Grype + Trivy configurations are a separate historical reconciliation after verified new uploads.

## Local report tests (no Docker required)

```sh
python3 -B -m unittest discover -s tests -v
```

Dependabot is configured for daily GitHub Actions dependency proposals. Immutable action commit pins and release asset SHA-256 values must be reviewed when updated; dependency proposals are not automatic production installations. A repository-level paused Dependabot state may still require an owner-authorized resume or reviewed PR merge.
