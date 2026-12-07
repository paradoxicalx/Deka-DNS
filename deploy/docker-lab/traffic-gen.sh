#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/docker-compose.yml}"
TARGET_HOST="${1:-172.28.0.11}"
LOOPS="${LOOPS:-1}"

dc() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

run_once() {
  local idx="$1"
  echo "=== [Run #${idx}] Target Resolver: ${TARGET_HOST} ==="

  echo "[1/4] Allowed client (lab-ns2 172.28.0.12 / PPPoE policy profile) -> allowed domain lookup"
  dc exec -T ns2 dig +noall +comments +answer +time=3 +tries=1 "@${TARGET_HOST}" example.com A || true

  echo "[2/4] Allowed client -> Komdigi RPZ blocked domain (judi-online.test A + AAAA anti-leak)"
  dc exec -T ns2 dig +noall +comments +answer +time=2 +tries=1 "@${TARGET_HOST}" judi-online.test A
  dc exec -T ns2 dig +noall +comments +answer +time=2 +tries=1 "@${TARGET_HOST}" judi-online.test AAAA

  echo "[3/4] External unlisted client (ns5-blank 172.28.0.15) -> Public Authoritative Reverse DNS (AA=1)"
  dc exec -T ns5-blank dig +noall +comments +answer +time=2 +tries=1 "@${TARGET_HOST}" 10.196.180.103.in-addr.arpa. PTR
  dc exec -T ns5-blank dig +noall +comments +answer +time=2 +tries=1 "@${TARGET_HOST}" 1.196.180.103.in-addr.arpa. PTR

  echo "[4/4] External unlisted client (ns5-blank 172.28.0.15) -> Recursive lookup (expect REFUSED)"
  local refused_out
  refused_out="$(dc exec -T ns5-blank dig +noall +comments +time=2 +tries=1 "@${TARGET_HOST}" example.com A)"
  printf '%s\n' "$refused_out"
  if ! grep -q "status: REFUSED" <<<"$refused_out"; then
    echo "ERROR: expected status: REFUSED for unlisted external client!" >&2
    exit 1
  fi
  echo "OK: Zero Open Resolver invariant verified (REFUSED)."
}

for i in $(seq 1 "$LOOPS"); do
  run_once "$i"
  if [[ "$i" -lt "$LOOPS" ]]; then
    sleep 1
  fi
done
