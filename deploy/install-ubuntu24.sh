#!/usr/bin/env bash
# One-command production installer for Deka-DNS on Ubuntu 24.04 Server.
# Sets up Unbound (127.0.0.1:5353), deka-edge (:53), deka-dns (:8443 + :80/:443),
# systemd units, sysctl UDP tuning, UFW firewall, and initial admin credentials.
set -euo pipefail

REPO="${DEKA_GH_REPO:-paradoxicalx/Deka-DNS}"
VERSION="latest"
TOKEN="${GITHUB_TOKEN:-}"
NODE_NAME=""
NODE_ROLE="rpz_puller"
ADVERTISE_IP=""
ADMIN_USER="admin"
ADMIN_PASS=""
ALLOW_UI_FROM=""
SKIP_UFW=0

usage() {
  cat <<EOF
Usage: curl -fsSL <raw-url> | sudo bash -s -- [options]
   or: sudo $0 [options]

Options:
  --repo <owner/repo>       GitHub repository (default: $REPO)
  --version <tag|latest>    Release tag (e.g. v0.1.0) or 'latest' (default: latest)
  --token <gh_token>        GitHub token for private repos (or set \$GITHUB_TOKEN)
  --ip <address>            Server IP for advertise_addr (default: auto-detected)
  --name <node_name>        Node name (default: hostname -s)
  --role <role>             rpz_puller | rpz_mirror | resolver (default: rpz_puller)
  --admin-user <username>   Initial admin username (default: admin)
  --admin-pass <password>   Initial admin password (default: auto-generated)
  --allow-ui-from <cidr>    Restrict :8443 in UFW to this IP/CIDR (default: open)
  --skip-ufw                Do not modify UFW firewall rules
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)          REPO="$2"; shift 2 ;;
    --version)       VERSION="$2"; shift 2 ;;
    --token)         TOKEN="$2"; shift 2 ;;
    --ip)            ADVERTISE_IP="$2"; shift 2 ;;
    --name)          NODE_NAME="$2"; shift 2 ;;
    --role)          NODE_ROLE="$2"; shift 2 ;;
    --admin-user)    ADMIN_USER="$2"; shift 2 ;;
    --admin-pass)    ADMIN_PASS="$2"; shift 2 ;;
    --allow-ui-from) ALLOW_UI_FROM="$2"; shift 2 ;;
    --skip-ufw)      SKIP_UFW=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "error: please run as root (sudo)" >&2
  exit 1
fi

case "$NODE_ROLE" in
  rpz_puller|rpz_mirror|resolver) ;;
  *) echo "error: invalid --role '$NODE_ROLE'" >&2; exit 2 ;;
esac

if [[ -z "$NODE_NAME" ]]; then
  NODE_NAME="$(hostname -s 2>/dev/null || echo ns1)"
fi

if [[ -z "$ADVERTISE_IP" ]]; then
  ADVERTISE_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  if [[ -z "$ADVERTISE_IP" ]]; then
    ADVERTISE_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "$ADVERTISE_IP" ]]; then
    echo "error: could not auto-detect server IPv4; pass --ip <address>" >&2
    exit 1
  fi
fi

GENERATED_PASS=0
if [[ -z "$ADMIN_PASS" ]]; then
  ADMIN_PASS="$( (set +o pipefail; tr -dc 'A-Za-z0-9!@#%_-' </dev/urandom | head -c 20) )"
  GENERATED_PASS=1
fi

gh_raw_fetch() {
  local path="$1"
  local out="$2"
  local url="https://raw.githubusercontent.com/${REPO}/main/${path}"
  if [[ -n "$TOKEN" ]]; then
    curl -fsSL -H "Authorization: Bearer ${TOKEN}" "$url" -o "$out"
  else
    curl -fsSL "$url" -o "$out"
  fi
}

echo "=== [1/7] Installing OS packages ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq unbound dns-root-data curl dnsutils ufw ca-certificates

echo "=== [2/7] Disabling systemd-resolved stub listener (:53) ==="
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat <<'EOF' > /etc/systemd/resolved.conf.d/no-stub.conf
[Resolve]
DNSStubListener=no
EOF
  systemctl restart systemd-resolved
  if [[ -f /run/systemd/resolve/resolv.conf ]]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  fi
fi

echo "=== [3/7] Installing deka-update and downloading binaries (${VERSION}) ==="
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

gh_raw_fetch "deploy/update-node.sh" "${TMP_DIR}/update-node.sh"
gh_raw_fetch "deploy/systemd/deka-edge.service" "${TMP_DIR}/deka-edge.service"
gh_raw_fetch "deploy/systemd/deka-dns.service" "${TMP_DIR}/deka-dns.service"
install -m 0755 "${TMP_DIR}/update-node.sh" /usr/local/bin/deka-update

if [[ -n "$TOKEN" ]]; then
  GITHUB_TOKEN="$TOKEN" /usr/local/bin/deka-update --repo "$REPO" --version "$VERSION"
else
  /usr/local/bin/deka-update --repo "$REPO" --version "$VERSION"
fi

echo "=== [4/7] Configuring Unbound (127.0.0.1:5353) ==="
systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
mkdir -p /etc/unbound/unbound.conf.d
cat <<'EOF' > /etc/unbound/unbound.conf.d/deka-dns.conf
server:
  interface: 127.0.0.1@5353
  do-ip4: yes
  do-ip6: no
  do-udp: yes
  do-tcp: yes
  access-control: 127.0.0.0/8 allow
  access-control: 0.0.0.0/0 refuse
  harden-glue: yes
  harden-dnssec-stripped: yes
  qname-minimisation: yes
  prefetch: yes
  prefetch-key: yes
  serve-expired: yes
  serve-expired-ttl: 86400
  num-threads: 2
  msg-cache-size: 32m
  rrset-cache-size: 64m
  outgoing-range: 1024
  hide-identity: yes
  hide-version: yes
  root-hints: "/usr/share/dns/root.hints"
  auto-trust-anchor-file: "/var/lib/unbound/root.key"

remote-control:
  control-enable: yes
  control-interface: 127.0.0.1
  control-port: 8953
EOF

if [[ -f /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf ]] &&
   grep -qs '^[[:space:]]*auto-trust-anchor-file:' /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf; then
  sed -i '/^[[:space:]]*auto-trust-anchor-file:/d' /etc/unbound/unbound.conf.d/deka-dns.conf
fi

if [[ ! -f /etc/unbound/unbound_server.key ]]; then
  unbound-control-setup >/dev/null
fi
unbound-checkconf
systemctl enable --now unbound
systemctl restart unbound

echo "=== [5/7] Configuring Deka-DNS & systemd services ==="
mkdir -p /etc/deka-dns /var/lib/deka-dns/snapshots /var/lib/deka-dns/artifacts
chmod 0750 /var/lib/deka-dns

cat <<EOF > /etc/deka-dns/config.yaml
data_dir: /var/lib/deka-dns
listen_addr: :8443
advertise_addr: ${ADVERTISE_IP}:8443
node_name: ${NODE_NAME}
node_role: ${NODE_ROLE}
edge_socket_path: /run/deka-dns/edge.sock
edge_dns_addr: 127.0.0.1:53
unbound_addr: 127.0.0.1:5353
unbound_control_addr: 127.0.0.1:8953
unbound_conf_path: /etc/unbound/unbound.conf.d/deka-dns.conf
block_page_enabled: true
block_page_http_addr: :80
block_page_https_addr: :443
provision_artifacts_dir: /var/lib/deka-dns/artifacts
EOF
chmod 0600 /etc/deka-dns/config.yaml

ln -sf /usr/local/bin/deka-dns /var/lib/deka-dns/artifacts/deka-dns
ln -sf /usr/local/bin/deka-edge /var/lib/deka-dns/artifacts/deka-edge

deka-dns reset-admin --data-dir /var/lib/deka-dns --username "$ADMIN_USER" --password "$ADMIN_PASS"

install -m 0644 "${TMP_DIR}/deka-edge.service" /etc/systemd/system/deka-edge.service
install -m 0644 "${TMP_DIR}/deka-dns.service" /etc/systemd/system/deka-dns.service

systemctl daemon-reload
systemctl enable deka-edge deka-dns
systemctl restart deka-edge deka-dns
sleep 2

echo "=== [6/7] Applying kernel UDP tuning ==="
cat <<'EOF' > /etc/sysctl.d/99-deka-dns.conf
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 4096
EOF
sysctl --system >/dev/null

if [[ "$SKIP_UFW" -eq 0 ]]; then
  echo "=== [7/7] Configuring UFW firewall ==="
  ufw allow 22/tcp comment 'SSH' >/dev/null
  ufw allow 53/udp comment 'DNS UDP' >/dev/null
  ufw allow 53/tcp comment 'DNS TCP' >/dev/null
  ufw allow 80/tcp comment 'Block Page HTTP' >/dev/null
  ufw allow 443/tcp comment 'Block Page HTTPS' >/dev/null
  if [[ -n "$ALLOW_UI_FROM" ]]; then
    ufw allow from "$ALLOW_UI_FROM" to any port 8443 proto tcp comment 'Deka Web UI / Cluster' >/dev/null
  else
    ufw allow 8443/tcp comment 'Deka Web UI / Cluster' >/dev/null
  fi
  ufw --force enable >/dev/null
else
  echo "=== [7/7] Skipping UFW (--skip-ufw) ==="
fi

echo ""
echo "=========================================================="
echo " Deka-DNS is installed and running!"
echo "=========================================================="
echo " Node Name  : ${NODE_NAME} (${NODE_ROLE})"
echo " Web UI     : https://${ADVERTISE_IP}:8443"
echo " Username   : ${ADMIN_USER}"
if [[ "$GENERATED_PASS" -eq 1 ]]; then
  echo " Password   : ${ADMIN_PASS}  (auto-generated; save this!)"
else
  echo " Password   : (as provided via --admin-pass)"
fi
echo " Services   : unbound=$(systemctl is-active unbound), deka-edge=$(systemctl is-active deka-edge), deka-dns=$(systemctl is-active deka-dns)"
echo " Update cmd : sudo deka-update --version latest"
if [[ -z "$ALLOW_UI_FROM" && "$SKIP_UFW" -eq 0 ]]; then
  echo " Tip        : Restrict :8443 to your NOC IP later via ufw!"
fi
echo "=========================================================="
