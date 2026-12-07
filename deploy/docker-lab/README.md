# Deka-DNS Local Docker Lab

Self-contained 6-container lab simulating an ISP 4-node DNS recursive cluster, an authoritative Komdigi RPZ primary (`AXFR` + `IXFR`), and a legacy BIND9 VPS ready for zero-touch provisioning.

## Topology (`172.28.0.0/24`)

| Service | Static IP | Role / Purpose | Host Ports |
| --- | --- | --- | --- |
| `mock-komdigi` | `172.28.0.10` | `trustpositifkominfo` RPZ primary (`AXFR` + delta `IXFR`) + HTTP bump API | `:18080` -> `:8080` |
| `ns1` | `172.28.0.11` | Seed node (`rpz_puller`), `deka-edge` + `unbound` + `deka-dns` | `:18441` -> `:8443`, `:15301` -> `:53`, `:18081` -> `:80` |
| `ns2` | `172.28.0.12` | Peer node (`rpz_mirror`), auto-joins `ns1` | `:18442` -> `:8443`, `:15302` -> `:53` |
| `ns3` | `172.28.0.13` | Peer node (`rpz_mirror`), auto-joins `ns1` | `:18443` -> `:8443`, `:15303` -> `:53` |
| `ns4` | `172.28.0.14` | Peer node (`resolver`), auto-joins `ns1` | `:18444` -> `:8443`, `:15304` -> `:53` |
| `ns5-blank` | `172.28.0.15` | Simulated legacy VPS running `bind9` (`196.180.103.in-addr.arpa`) + OpenSSH | `:12225` -> `:22` |

## Lab Credentials (DEV-ONLY)

> **Warning:** Credentials below are strictly for the local isolated Docker Lab and must never be used in production.

- **Web UI / API (`ns1`–`ns4`):** `https://localhost:18441` (user: `admin`, password: `deka-lab-admin`)
- **Legacy VPS SSH (`ns5-blank`):** host `172.28.0.15` port `22`, user `root`, password `deka-lab-ssh-only`

## Quick Start

```bash
# 1. Start the full 6-container lab
docker compose -f deploy/docker-lab/docker-compose.yml up -d --build

# 2. Check container health
docker compose -f deploy/docker-lab/docker-compose.yml ps

# 3. Generate test traffic (allowed, Komdigi blocked + AAAA anti-leak, PTR AA=1, REFUSED)
./deploy/docker-lab/traffic-gen.sh

# Continuous traffic stream for WebSocket Live Queries testing:
LOOPS=10 ./deploy/docker-lab/traffic-gen.sh
```

## Testing Komdigi Incremental `IXFR` Live

1. Inspect current zone serial and blocked domains:
   ```bash
   curl -s http://127.0.0.1:18080/status | jq .
   ```
2. Bump the zone serial with additions and removals:
   ```bash
   curl -s -X POST http://127.0.0.1:18080/bump \
     -H 'Content-Type: application/json' \
     -d '{"add":["baru-diblokir.test"],"remove":["slot-gacor.test"]}' | jq .
   ```
3. Trigger Komdigi sync on `ns1` from the Web UI (**RPZ & Policies → Sync Komdigi Now**) or wait for the 30s poll interval, then query `baru-diblokir.test`:
   ```bash
   docker compose -f deploy/docker-lab/docker-compose.yml exec -T ns2 \
     dig @172.28.0.11 baru-diblokir.test A
   ```

## Testing Imperative Policy Sync (`Pending Sync`)

`ns2`, `ns3`, and `ns4` receive cluster policies from `ns1` via mTLS gossip, but per Deka-DNS policy safety invariants they remain in **Pending Sync** until an operator clicks **Sync Now** (or **Sync All Pending**) in the Web UI (`https://localhost:18441`).

## Testing Zero-Touch Provisioner + Legacy BIND9 Migration (`ns5-blank`)

In the Web UI at `https://localhost:18441` → **Nodes → Add / Provision Node**:
- **SSH Host:** `172.28.0.15` (port `22`)
- **Username / Auth:** `root` / Password `deka-lab-ssh-only`
- **Node Name:** `ns5` (`Advertise Addr`: `172.28.0.15:8443`, `Role`: `resolver`)
- Click **Run Preflight** to inspect `bind9` and `/etc/bind/db.103.180.196` (`196.180.103.in-addr.arpa`), then **Start Provisioning** to import the reverse zone, back up `/etc/bind`, stop BIND9, configure Unbound, and join `ns5` into the cluster.

## Tear Down

```bash
docker compose -f deploy/docker-lab/docker-compose.yml down -v
```
