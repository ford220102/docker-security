#!/usr/bin/env bash
# GitHub-hosted CI only. No installation scripts or mutable latest tags.
set -euo pipefail
[[ $# == 1 && -n "$1" && ! -e "$1" ]] || { echo 'Expected fresh scanner directory' >&2; exit 2; }
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Expected GitHub Linux x86_64 runner' >&2; exit 2; }
mkdir -m 700 -- "$1"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# Use an explicit destination variable rather than PATH/current-directory state.
scanner_dir="$1"
fetch_verified() {
  local name="$1" url="$2" hash="$3"
  local file="$work/$name.tar.gz"
  curl --fail --show-error --silent --location --retry 3 --retry-delay 3 --output "$file" "$url"
  printf '%s  %s\n' "$hash" "$file" | sha256sum --check --strict
  tar -xzf "$file" --no-same-owner --no-same-permissions -C "$scanner_dir" "$name"
  [[ -f "$scanner_dir/$name" && ! -L "$scanner_dir/$name" ]]
  chmod 0755 "$scanner_dir/$name"
}
# Exact release asset digests from GitHub expanded_assets/v0.71.2 and v0.122.1.
fetch_verified trivy 'https://github.com/aquasecurity/trivy/releases/download/v0.71.2/trivy_0.71.2_Linux-64bit.tar.gz' '0510e71e2fd39bf863856d499c8dc19feb4e7336546394c502a8f5cc7ab27460'
fetch_verified grype 'https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz' 'f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538'
