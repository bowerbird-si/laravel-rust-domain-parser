#!/usr/bin/env bash
# Syncs the bundled Mozilla Public Suffix List (MPL-2.0), the IANA Root Zone
# Top-Level Domain list, and the official PSL test vectors (CC0-1.0) pinned to
# the PSL commit, and writes crates/laravel-rust-domain-parser-core/data/manifest.json
# with source URLs, upstream version/commit metadata, sizes, and SHA-256 checksums.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA_DIR="$ROOT/crates/laravel-rust-domain-parser-core/data"
TEST_DATA_DIR="$ROOT/crates/laravel-rust-domain-parser-core/tests/data"

PSL_URL="https://publicsuffix.org/list/public_suffix_list.dat"
IANA_URL="https://data.iana.org/TLD/tlds-alpha-by-domain.txt"

mkdir -p "$DATA_DIR" "$TEST_DATA_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 --max-filesize 4194304 \
  "$PSL_URL" -o "$TMP_DIR/public_suffix_list.dat"

curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 --max-filesize 524288 \
  "$IANA_URL" -o "$TMP_DIR/tlds-alpha-by-domain.txt"

PSL_COMMIT="$(sed -n '1,40s/^\/\/ COMMIT:[[:space:]]*\([0-9a-f]\{40\}\).*/\1/p' "$TMP_DIR/public_suffix_list.dat" | head -n 1)"
if [[ -z "$PSL_COMMIT" ]]; then
  echo "Failed to extract PSL commit hash from public_suffix_list.dat" >&2
  exit 1
fi

PSL_TESTS_URL="https://raw.githubusercontent.com/publicsuffix/list/${PSL_COMMIT}/tests/tests.txt"
curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 --max-filesize 262144 \
  "$PSL_TESTS_URL" -o "$TMP_DIR/psl_tests.txt"

# Basic sanity validation before replacing committed snapshots.
grep -q '^// ===BEGIN ICANN DOMAINS===' "$TMP_DIR/public_suffix_list.dat"
grep -q '^// ===END ICANN DOMAINS===' "$TMP_DIR/public_suffix_list.dat"
grep -q '^// ===BEGIN PRIVATE DOMAINS===' "$TMP_DIR/public_suffix_list.dat"
grep -q '^// ===END PRIVATE DOMAINS===' "$TMP_DIR/public_suffix_list.dat"
grep -q '^# Version [0-9]\+, Last Updated ' "$TMP_DIR/tlds-alpha-by-domain.txt"
grep -q '^example\.COM example\.com$' "$TMP_DIR/psl_tests.txt"

mv "$TMP_DIR/public_suffix_list.dat" "$DATA_DIR/public_suffix_list.dat"
mv "$TMP_DIR/tlds-alpha-by-domain.txt" "$DATA_DIR/tlds-alpha-by-domain.txt"
mv "$TMP_DIR/psl_tests.txt" "$TEST_DATA_DIR/psl_tests.txt"

python3 - "$DATA_DIR" "$TEST_DATA_DIR" "$PSL_URL" "$IANA_URL" "$PSL_TESTS_URL" "$PSL_COMMIT" <<'PY'
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

data_dir = Path(sys.argv[1])
test_data_dir = Path(sys.argv[2])
psl_url, iana_url, psl_tests_url, psl_commit = sys.argv[3:7]

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

psl_path = data_dir / "public_suffix_list.dat"
psl_text = psl_path.read_text(encoding="utf-8")
psl_version = None
for line in psl_text.splitlines()[:40]:
    if m := re.match(r"^// VERSION:\s*(\S+)", line):
        psl_version = m.group(1)

iana_path = data_dir / "tlds-alpha-by-domain.txt"
iana_first = iana_path.read_text(encoding="utf-8").splitlines()[0]
m = re.match(r"^# Version (\d+), Last Updated (.+)$", iana_first)
if not m:
    raise SystemExit(f"Unexpected IANA header: {iana_first!r}")
iana_version, iana_updated = m.group(1), m.group(2)

tests_path = test_data_dir / "psl_tests.txt"

manifest = {
    "synced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "public_suffix_list": {
        "file": "crates/laravel-rust-domain-parser-core/data/public_suffix_list.dat",
        "source_url": psl_url,
        "license": "MPL-2.0",
        "version": psl_version,
        "commit": psl_commit,
        "bytes": psl_path.stat().st_size,
        "sha256": sha256(psl_path),
    },
    "iana_top_level_domains": {
        "file": "crates/laravel-rust-domain-parser-core/data/tlds-alpha-by-domain.txt",
        "source_url": iana_url,
        "provenance_url": "https://www.iana.org/domains/root/files",
        "notes": "Authoritative factual root-zone TLD list published by IANA",
        "version": iana_version,
        "last_updated": iana_updated,
        "bytes": iana_path.stat().st_size,
        "sha256": sha256(iana_path),
    },
    "psl_test_vectors": {
        "file": "crates/laravel-rust-domain-parser-core/tests/data/psl_tests.txt",
        "source_url": psl_tests_url,
        "commit": psl_commit,
        "license": "CC0-1.0",
        "bytes": tests_path.stat().st_size,
        "sha256": sha256(tests_path),
    },
}

(data_dir / "manifest.json").write_text(
    json.dumps(manifest, indent=2, sort_keys=False) + "\n",
    encoding="utf-8",
)
print(json.dumps(manifest, indent=2))
PY
