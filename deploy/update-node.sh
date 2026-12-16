#!/usr/bin/env bash
# Zero/minimal-downtime updater for Deka-DNS VPS nodes from GitHub Releases.
# Supports public & private GitHub repositories, SHA256 verification, skip-if-unchanged,
# atomic binary replacement, and fast rollback.
set -euo pipefail

REPO="${DEKA_GH_REPO:-paradoxicalx/Deka-DNS}"
VERSION="latest"
COMPONENT="all"
TOKEN="${GITHUB_TOKEN:-}"
INSTALL_DIR="/usr/local/bin"
BACKUP_DIR="/var/lib/deka-dns/backups"
DRY_RUN=0
ROLLBACK=0

usage() {
  cat <<EOF
Usage: sudo $0 [options]

Options:
  --repo <owner/repo>       GitHub repository (default: $REPO or \$DEKA_GH_REPO)
  --version <tag|latest>    Release tag (e.g. v0.2.0) or 'latest' (default: latest)
  --component <name>        all | deka-dns | deka-edge (default: all)
  --token <gh_token>        GitHub token for private repos (or set \$GITHUB_TOKEN)
  --rollback                Restore previous .bak binaries and restart services
  --dry-run                 Download & verify only; do not replace binaries or restart
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)      REPO="$2"; shift 2 ;;
    --version)   VERSION="$2"; shift 2 ;;
    --component) COMPONENT="$2"; shift 2 ;;
    --token)     TOKEN="$2"; shift 2 ;;
    --rollback)  ROLLBACK=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$COMPONENT" in
  all|deka-dns|deka-edge) ;;
  *) echo "error: invalid --component '$COMPONENT' (expected all, deka-dns, or deka-edge)" >&2; exit 2 ;;
esac

if [[ "$DRY_RUN" -eq 0 && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "error: run as root (sudo) or pass --dry-run" >&2
  exit 1
fi

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) echo "error: unsupported architecture $(uname -m)" >&2; exit 1 ;;
  esac
}

restart_service() {
  local svc="$1"
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files "${svc}.service" >/dev/null 2>&1; then
    echo "-> Restarting ${svc}.service..."
    systemctl restart "${svc}.service"
    if ! systemctl is-active --quiet "${svc}.service"; then
      echo "error: ${svc}.service failed to start! Check: journalctl -u ${svc} -n 50" >&2
      return 1
    fi
    echo "   ${svc}.service is active."
  else
    echo "   (systemd unit ${svc}.service not found; skipped restart)"
  fi
}

do_rollback() {
  local targets=()
  [[ "$COMPONENT" == "all" || "$COMPONENT" == "deka-dns" ]] && targets+=("deka-dns")
  [[ "$COMPONENT" == "all" || "$COMPONENT" == "deka-edge" ]] && targets+=("deka-edge")

  for bin in "${targets[@]}"; do
    local bak="${BACKUP_DIR}/${bin}.bak"
    local dst="${INSTALL_DIR}/${bin}"
    if [[ ! -f "$bak" ]]; then
      echo "error: backup not found: $bak" >&2
      exit 1
    fi
    echo "-> Restoring $dst from $bak"
    install -m 0755 "$bak" "${dst}.rollback"
    mv -f "${dst}.rollback" "$dst"
    restart_service "$bin"
  done
  echo "Rollback complete."
}

if [[ "$ROLLBACK" -eq 1 ]]; then
  do_rollback
  exit 0
fi

for cmd in curl sha256sum install; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command '$cmd' not found" >&2
    exit 1
  fi
done

ARCH="$(detect_arch)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

gh_curl() {
  local args=(-fsSL)
  if [[ -n "$TOKEN" ]]; then
    args+=(-H "Authorization: Bearer ${TOKEN}")
  fi
  curl "${args[@]}" "$@"
}

# Resolve release metadata via GitHub API so both public and private repos work cleanly.
if [[ "$VERSION" == "latest" ]]; then
  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
else
  API_URL="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
fi

echo "-> Fetching release metadata (${REPO} @ ${VERSION}, arch=${ARCH})..."
RELEASE_JSON="${TMP_DIR}/release.json"
gh_curl -H "Accept: application/vnd.github+json" "$API_URL" -o "$RELEASE_JSON"

TAG_NAME="$(grep -m1 '"tag_name"' "$RELEASE_JSON" | sed -E 's/.*"tag_name":[[:space:]]*"([^"]+)".*/\1/')"
if [[ -z "$TAG_NAME" ]]; then
  echo "error: failed to resolve tag_name from $API_URL" >&2
  exit 1
fi
echo "   Resolved tag: ${TAG_NAME}"

asset_api_url() {
  local asset_name="$1"
  # Parse matching asset object's API url ("https://api.github.com/repos/.../releases/assets/<id>")
  awk -v name="$asset_name" '
    /"url":/ && /releases\/assets\// {
      gsub(/.*"url":[[:space:]]*"|".*/, "", $0); last_url = $0
    }
    /"name":/ {
      n = $0; gsub(/.*"name":[[:space:]]*"|".*/, "", n);
      if (n == name) { print last_url; exit }
    }
  ' "$RELEASE_JSON"
}

download_asset() {
  local asset_name="$1"
  local out_path="$2"
  local api_asset
  api_asset="$(asset_api_url "$asset_name")"
  if [[ -z "$api_asset" ]]; then
    echo "error: asset '${asset_name}' not found in release ${TAG_NAME}" >&2
    exit 1
  fi
  gh_curl -H "Accept: application/octet-stream" "$api_asset" -o "$out_path"
}

echo "-> Downloading SHA256SUMS.txt..."
download_asset "SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

TARGETS=()
[[ "$COMPONENT" == "all" || "$COMPONENT" == "deka-dns" ]] && TARGETS+=("deka-dns")
[[ "$COMPONENT" == "all" || "$COMPONENT" == "deka-edge" ]] && TARGETS+=("deka-edge")

CHANGED=()
for bin in "${TARGETS[@]}"; do
  asset="${bin}-linux-${ARCH}"
  dl_file="${TMP_DIR}/${asset}"
  echo "-> Downloading ${asset}..."
  download_asset "$asset" "$dl_file"

  expected_sum="$(grep "  ${asset}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
  actual_sum="$(sha256sum "$dl_file" | awk '{print $1}')"
  if [[ -z "$expected_sum" || "$expected_sum" != "$actual_sum" ]]; then
    echo "error: SHA256 mismatch for ${asset} (expected=${expected_sum:-none}, actual=${actual_sum})" >&2
    exit 1
  fi
  echo "   SHA256 verified (${actual_sum:0:12}...)"

  dst="${INSTALL_DIR}/${bin}"
  if [[ -f "$dst" ]]; then
    cur_sum="$(sha256sum "$dst" | awk '{print $1}')"
    if [[ "$cur_sum" == "$actual_sum" ]]; then
      echo "   ${bin} is already up to date (unchanged)."
      continue
    fi
  fi
  CHANGED+=("$bin")
done

if [[ "${#CHANGED[@]}" -eq 0 ]]; then
  echo "All requested components are already up to date."
  exit 0
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Would update: ${CHANGED[*]}"
  exit 0
fi

mkdir -p "$BACKUP_DIR"
for bin in "${CHANGED[@]}"; do
  asset="${bin}-linux-${ARCH}"
  dst="${INSTALL_DIR}/${bin}"
  if [[ -f "$dst" ]]; then
    cp -f "$dst" "${BACKUP_DIR}/${bin}.bak"
    echo "-> Backed up ${dst} -> ${BACKUP_DIR}/${bin}.bak"
  fi
  install -m 0755 "${TMP_DIR}/${asset}" "${dst}.new"
  mv -f "${dst}.new" "$dst"
  echo "-> Updated ${dst}"
done

# Restart deka-dns first (control plane; zero DNS downtime), then deka-edge if changed.
for bin in "${CHANGED[@]}"; do
  if [[ "$bin" == "deka-dns" ]]; then
    restart_service "deka-dns"
  fi
done
for bin in "${CHANGED[@]}"; do
  if [[ "$bin" == "deka-edge" ]]; then
    restart_service "deka-edge"
    if command -v dig >/dev/null 2>&1; then
      if dig @127.0.0.1 +time=2 +tries=1 example.com >/dev/null 2>&1; then
        echo "   DNS health check OK (dig @127.0.0.1 example.com)."
      else
        echo "warning: local dig check failed; verify deka-edge and unbound logs." >&2
      fi
    fi
  fi
done

echo "Update to ${TAG_NAME} complete."
