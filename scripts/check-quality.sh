#!/usr/bin/env bash
# Codebase hygiene & anti-spaghetti quality gate (zero external dependencies).
set -euo pipefail

MAX_FILE_LINES="${MAX_FILE_LINES:-900}"
ROOT_DIRS=(api cmd pkg sdk)
ALL_DIRS=(api cmd pkg sdk tests examples)

fail=0

echo "[1/6] Checking gofmt..."
unformatted="$(gofmt -l "${ALL_DIRS[@]}")"
if [ -n "$unformatted" ]; then
  echo "FAIL: unformatted Go files:"
  echo "$unformatted"
  fail=1
fi

echo "[2/6] Checking English-only Go comments..."
if grep -P '' /dev/null 2>/dev/null; then
  if grep -rn -P '^\s*//.*[\x{4e00}-\x{9fff}]' "${ALL_DIRS[@]}" --include='*.go'; then
    echo "FAIL: non-English GoDoc/comments found above"
    fail=1
  fi
elif command -v perl >/dev/null 2>&1; then
  if find "${ALL_DIRS[@]}" -name '*.go' -print0 | xargs -0 perl -CSD -ne 'if (/^\s*\/\/.*[\x{4e00}-\x{9fff}]/) { print "$ARGV:$.:$_"; $found=1 } END { exit($found ? 0 : 1) }' 2>/dev/null; then
    echo "FAIL: non-English GoDoc/comments found above"
    fail=1
  fi
fi

echo "[3/6] Checking non-test Go file size limit (<= ${MAX_FILE_LINES} lines)..."
oversized="$(find "${ROOT_DIRS[@]}" -name '*.go' ! -name '*_test.go' -exec wc -l {} + \
  | awk -v max="$MAX_FILE_LINES" '$2 != "total" && $1 > max { printf "  %5d lines  %s\n", $1, $2 }')"
if [ -n "$oversized" ]; then
  echo "FAIL: oversized Go files exceed ${MAX_FILE_LINES} lines (split by responsibility):"
  echo "$oversized"
  fail=1
fi

echo "[4/6] Checking forbidden runtime Must* calls in production controlplane/transport/ext..."
bad_must="$(grep -rnE '\b(rpcutil\.MustNewServer|rpcutil\.MustNewClient|nxrpc\.MustNewServer|nxrpc\.MustNewClient|mustDefaultQuicTLSConfig)\(' \
  pkg/controlplane pkg/transport pkg/ext cmd sdk --include='*.go' --exclude='*_test.go' || true)"
if [ -n "$bad_must" ]; then
  echo "FAIL: forbidden panicking Must* call in production path:"
  echo "$bad_must"
  fail=1
fi

echo "[5/6] Checking stale TODO/FIXME/HACK/XXX markers..."
stale="$(grep -rnE '//.*\b(TODO|FIXME|HACK|XXX)\b' "${ROOT_DIRS[@]}" --include='*.go' --exclude='*_test.go' || true)"
if [ -n "$stale" ]; then
  echo "FAIL: unresolved TODO/FIXME/HACK/XXX comments:"
  echo "$stale"
  fail=1
fi

echo "[6/6] Checking shell scripts syntax..."
if ! sh -n deploy/install.sh; then
  echo "FAIL: deploy/install.sh failed POSIX sh syntax check"
  fail=1
fi
if ! bash -n scripts/check-quality.sh; then
  echo "FAIL: scripts/check-quality.sh failed bash syntax check"
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "Quality gate FAILED."
  exit 1
fi

echo "Quality gate PASSED."
