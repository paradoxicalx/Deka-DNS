#!/usr/bin/env bash
set -euo pipefail

NODE_NAME="${DEKA_NODE_NAME:-$(hostname)}"
NODE_ROLE="${DEKA_NODE_ROLE:-resolver}"
ADVERTISE_ADDR="${DEKA_ADVERTISE_ADDR:-127.0.0.1:8443}"
IS_SEED="${DEKA_IS_SEED:-false}"
SHARED_DIR="${DEKA_SHARED_DIR:-/lab-shared}"
JOIN_TOKEN_FILE="${SHARED_DIR}/join-token"
ADMIN_USER="${DEKA_LAB_ADMIN_USER:-admin}"
ADMIN_PASS="${DEKA_LAB_ADMIN_PASS:-deka-lab-admin}"
MOCK_RPZ_DNS="${DEKA_MOCK_RPZ_DNS:-172.28.0.10:53}"

mkdir -p /var/lib/deka-dns/snapshots /var/lib/deka-dns/rpz /var/lib/deka-dns/artifacts \
  /etc/deka-dns /etc/unbound/unbound.conf.d /var/lib/unbound /run/deka-dns "$SHARED_DIR"
chmod 0750 /var/lib/deka-dns
chmod 0700 /run/deka-dns

if [[ ! -f /etc/unbound/unbound_control.pem ]] && command -v unbound-control-setup >/dev/null 2>&1; then
  unbound-control-setup >/dev/null 2>&1 || true
fi

if [[ ! -f /var/lib/unbound/root.key ]]; then
  if [[ -f /usr/share/dns/root.key ]]; then
    cp /usr/share/dns/root.key /var/lib/unbound/root.key
  elif command -v unbound-anchor >/dev/null 2>&1; then
    unbound-anchor -a /var/lib/unbound/root.key >/dev/null 2>&1 || true
  fi
fi
chown -R unbound:unbound /var/lib/unbound 2>/dev/null || true

if [[ ! -f /etc/unbound/unbound.conf.d/deka-dns.conf ]]; then
  cat > /etc/unbound/unbound.conf.d/deka-dns.conf <<'EOF'
# Managed for Deka-DNS Docker Lab (loopback-only recursive backend)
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
fi

# The stock unbound package already declares auto-trust-anchor-file in its own drop-in. Declaring it a
# second time makes Unbound report "trust anchor presented twice" once it has rewritten root.key, and
# the node then cannot restart. Run on every start so volumes created before this check heal too.
if grep -qs '^[[:space:]]*auto-trust-anchor-file:' /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf; then
  sed -i '/^[[:space:]]*auto-trust-anchor-file:/d' /etc/unbound/unbound.conf.d/deka-dns.conf
fi

cat > /etc/deka-dns/config.yaml <<EOF
data_dir: /var/lib/deka-dns
listen_addr: :8443
advertise_addr: ${ADVERTISE_ADDR}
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

if [[ "$IS_SEED" == "true" ]]; then
  # Clear stale join token from previous ephemeral volumes if this seed has no CA yet.
  if [[ ! -f /var/lib/deka-dns/pki/ca.crt ]]; then
    rm -f "$JOIN_TOKEN_FILE"
  fi
else
  if [[ ! -f /var/lib/deka-dns/pki/ca.crt ]]; then
    echo "[${NODE_NAME}] waiting for cluster join token at ${JOIN_TOKEN_FILE}..."
    for _ in $(seq 1 60); do
      if [[ -s "$JOIN_TOKEN_FILE" ]]; then
        break
      fi
      sleep 1
    done
    if [[ ! -s "$JOIN_TOKEN_FILE" ]]; then
      echo "[${NODE_NAME}] error: timed out waiting for ${JOIN_TOKEN_FILE}" >&2
      exit 1
    fi

    JOIN_TOKEN="$(tr -d '[:space:]' < "$JOIN_TOKEN_FILE")"
    joined=0
    for attempt in $(seq 1 20); do
      if deka-dns join \
        --token "$JOIN_TOKEN" \
        --data-dir /var/lib/deka-dns \
        --name "$NODE_NAME" \
        --advertise "$ADVERTISE_ADDR" \
        --role "$NODE_ROLE"; then
        joined=1
        break
      fi
      echo "[${NODE_NAME}] join attempt ${attempt}/20 failed; retrying in 2s..."
      sleep 2
    done
    if [[ "$joined" -ne 1 ]]; then
      echo "[${NODE_NAME}] error: failed to join cluster" >&2
      exit 1
    fi
  fi
fi

UNBOUND_PID=""
EDGE_PID=""
CTRL_PID=""
BOOT_PID=""

shutdown_children() {
  echo "[${NODE_NAME}] shutting down..."
  for pid in "$BOOT_PID" "$CTRL_PID" "$EDGE_PID" "$UNBOUND_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  wait "$CTRL_PID" 2>/dev/null || true
  wait "$EDGE_PID" 2>/dev/null || true
  wait "$UNBOUND_PID" 2>/dev/null || true
  exit 0
}
trap shutdown_children SIGTERM SIGINT

echo "[${NODE_NAME}] validating unbound configuration..."
unbound-checkconf /etc/unbound/unbound.conf

echo "[${NODE_NAME}] starting unbound (127.0.0.1:5353)..."
unbound -d -c /etc/unbound/unbound.conf &
UNBOUND_PID=$!

echo "[${NODE_NAME}] starting deka-edge (:53 -> 127.0.0.1:5353)..."
deka-edge \
  --listen-udp 0.0.0.0:53 \
  --listen-tcp 0.0.0.0:53 \
  --upstream 127.0.0.1:5353 \
  --snapshot /var/lib/deka-dns/snapshots/active-edge.bin \
  --ipc-socket /run/deka-dns/edge.sock &
EDGE_PID=$!

for _ in $(seq 1 50); do
  if [[ -S /run/deka-dns/edge.sock ]]; then
    break
  fi
  sleep 0.1
done

echo "[${NODE_NAME}] starting deka-dns control plane (:8443, role=${NODE_ROLE})..."
deka-dns serve --config /etc/deka-dns/config.yaml &
CTRL_PID=$!

bootstrap_seed() {
  local base="https://127.0.0.1:8443"
  local cookie_jar="/tmp/deka-lab-cookies"
  rm -f "$cookie_jar"

  local ready=0
  for _ in $(seq 1 60); do
    if curl -skf "${base}/api/v1/auth/status" >/tmp/auth-status.json 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.5
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "[${NODE_NAME}] warning: control plane did not become ready for seed bootstrap" >&2
    return 0
  fi

  local needs_setup
  needs_setup="$(jq -r '.needs_setup // false' /tmp/auth-status.json)"
  if [[ "$needs_setup" == "true" ]]; then
    curl -skf -X POST "${base}/api/v1/auth/setup" \
      -H "Content-Type: application/json" \
      -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" >/dev/null
    echo "[${NODE_NAME}] initialized lab admin user '${ADMIN_USER}'"
  fi

  curl -skf -c "$cookie_jar" -X POST "${base}/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" >/dev/null

  local token_json token_val
  token_json="$(curl -skf -b "$cookie_jar" -X POST "${base}/api/v1/cluster/join-tokens" \
    -H "Content-Type: application/json" \
    -d '{"ttl_seconds":86400,"max_uses":16}')"
  token_val="$(printf '%s' "$token_json" | jq -r '.token // empty')"
  if [[ -n "$token_val" ]]; then
    printf '%s\n' "$token_val" > "${JOIN_TOKEN_FILE}.tmp"
    mv "${JOIN_TOKEN_FILE}.tmp" "$JOIN_TOKEN_FILE"
    echo "[${NODE_NAME}] published cluster join token to ${JOIN_TOKEN_FILE}"
  fi

  if [[ ! -f /var/lib/deka-dns/.lab-seeded ]]; then
    # One example RPZ source pointing at the mock feed. The product ships with no sources.
    curl -skf -b "$cookie_jar" -X PUT "${base}/api/v1/cluster/policies/rpz_sources" \
      -H "Content-Type: application/json" \
      -d "[{\"id\":\"lab-blocklist\",\"name\":\"Lab blocklist\",\"zone\":\"lab-blocklist\",\"servers\":[\"${MOCK_RPZ_DNS}\"],\"poll_interval_seconds\":30,\"mode\":\"direct_pull\",\"enabled\":true}]" >/dev/null

    curl -skf -b "$cookie_jar" -X PUT "${base}/api/v1/cluster/policies/subnet_policies" \
      -H "Content-Type: application/json" \
      -d '[
        {
          "cidr":"127.0.0.1/32",
          "group_name":"lab-loopback",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        },
        {
          "cidr":"172.28.0.11/32",
          "group_name":"lab-ns1",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        },
        {
          "cidr":"172.28.0.12/32",
          "group_name":"lab-ns2",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        },
        {
          "cidr":"172.28.0.13/32",
          "group_name":"lab-ns3",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        },
        {
          "cidr":"172.28.0.14/32",
          "group_name":"lab-ns4",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        },
        {
          "cidr":"192.168.88.0/24",
          "group_name":"pppoe-users",
          "policy_profile":1,
          "allow_recursion":true,
          "filtering_enabled":true,
          "block_action":"block_page_redirect",
          "block_ipv4":"172.28.0.11",
          "block_ipv6":null,
          "whitelist_domains":[]
        }
      ]' >/dev/null

    curl -skf -b "$cookie_jar" -X PUT "${base}/api/v1/cluster/policies/reverse_zones" \
      -H "Content-Type: application/json" \
      -d '[
        {
          "zone":"196.180.103.in-addr.arpa.",
          "ttl":3600,
          "soa":{
            "mname":"ns1.deka-lab.internal.",
            "rname":"hostmaster.deka-lab.internal.",
            "serial":2026120501,
            "refresh":3600,
            "retry":900,
            "expire":604800,
            "minimum":300
          },
          "ns_records":["ns1.deka-lab.internal."],
          "glue":[
            {"name":"ns1.deka-lab.internal.","ipv4":["103.180.196.169"],"ipv6":[]}
          ],
          "auto_ptr_template":"{a}-{b}-{c}-{d}.as149369.deka.net.id.",
          "overrides":{"103.180.196.10":"mail.klien.co.id."}
        }
      ]' >/dev/null

    curl -skf -b "$cookie_jar" -X PUT "${base}/api/v1/cluster/policies/blockpage_config" \
      -H "Content-Type: application/json" \
      -d '{"enabled":true,"brand_name":"Deka-DNS Lab","title":"Akses Situs Dibatasi","regulation_text":"Permenkomdigi No. 5 Tahun 2020 (Lab Mode)","message":"Domain ini diblokir oleh kebijakan penapisan (RPZ Lab).","https_mode":"fast_close"}' >/dev/null

    # A new source only takes effect after Sync Now, so apply first, then pull it.
    curl -skf -b "$cookie_jar" -X POST "${base}/api/v1/local/sync-now" >/dev/null || true
    curl -skf -b "$cookie_jar" -X POST "${base}/api/v1/local/rpz/sync" -H "Content-Type: application/json" -d '{}' >/dev/null || true
    touch /var/lib/deka-dns/.lab-seeded
    echo "[${NODE_NAME}] seeded lab policies, an example RPZ source, and reverse zone 196.180.103.in-addr.arpa."
  fi

  rm -f "$cookie_jar" /tmp/auth-status.json
}

if [[ "$IS_SEED" == "true" ]]; then
  bootstrap_seed &
  BOOT_PID=$!
fi

# Monitor primary processes; exit if any critical plane terminates unexpectedly.
while true; do
  if ! kill -0 "$UNBOUND_PID" 2>/dev/null; then
    echo "[${NODE_NAME}] unbound exited unexpectedly" >&2
    exit 1
  fi
  if ! kill -0 "$EDGE_PID" 2>/dev/null; then
    echo "[${NODE_NAME}] deka-edge exited unexpectedly" >&2
    exit 1
  fi
  if ! kill -0 "$CTRL_PID" 2>/dev/null; then
    echo "[${NODE_NAME}] deka-dns exited unexpectedly" >&2
    exit 1
  fi
  sleep 2
done
