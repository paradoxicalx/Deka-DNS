# Deka-DNS Production Deployment & Update Guide (VPS / Bare-Metal)

Deka-DNS is designed to run directly on Linux (Debian/Ubuntu) with three separated `systemd` services (`unbound`, `deka-edge`, `deka-dns`) so control-plane updates never drop customer DNS traffic.

## 1. GitHub CI/CD Workflows

Two workflows are included under `.github/workflows/`:

- **CI (`.github/workflows/ci.yml`)**: Runs on every push/PR to `main` (`web` typecheck & build, `go test -race ./...` & `go vet`, `cargo fmt`, `cargo clippy`, `cargo test`).
- **Release (`.github/workflows/release.yml`)**: Runs automatically when pushing a version tag (`v*.*.*`) or via **Actions -> Release -> Run workflow**.
  - Builds `linux/amd64` and `linux/arm64` static/release binaries (`deka-dns-linux-*`, `deka-edge-linux-*`) with the Web UI embedded and `SHA256SUMS.txt`.
  - Publishes all artifacts to **GitHub Releases**.

To cut a new release:

```bash
git tag v0.2.0
git push origin v0.2.0
```

## 2. Initial Seed Node Setup (First VPS)

1. Install `unbound` and disable `systemd-resolved` stub listener if it holds port `:53`:
   ```bash
   sudo apt-get update && sudo apt-get install -y unbound curl dnsutils
   ```
2. Download the latest binaries using `deploy/update-node.sh` (or install from GitHub Releases):
   ```bash
   sudo ./deploy/update-node.sh --repo paradoxicalx/Deka-DNS --version latest
   ```
3. Install the `systemd` unit files from `deploy/systemd/`:
   ```bash
   sudo cp deploy/systemd/deka-dns.service deploy/systemd/deka-edge.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now deka-edge deka-dns
   ```
4. For additional nodes (`ns2`, `ns3`, ...), provision a clean Linux VPS with SSH access and add it via **Provision Node** in the Web UI (`https://<seed-ip>:8443`).

## 3. Rolling Updates on Production VPS

Copy `deploy/update-node.sh` to `/usr/local/bin/deka-update` on each VPS:

```bash
sudo install -m 0755 deploy/update-node.sh /usr/local/bin/deka-update
```

Update to the latest GitHub Release (verifies SHA256, skips unchanged binaries, backs up to `/var/lib/deka-dns/backups/`, and restarts only what changed):

```bash
sudo deka-update --version latest
```

For a **private GitHub repository**, pass a read-only Personal Access Token (`contents:read`):

```bash
sudo GITHUB_TOKEN=ghp_xxx deka-update --version latest
```

### Rolling update across a multi-node cluster from your workstation

Update secondary/mirror nodes first, verify, then update the seed node:

```bash
for host in ns2.isp.net.id ns3.isp.net.id ns1.isp.net.id; do
  echo "=== Updating $host ==="
  ssh root@"$host" "deka-update --version v0.2.0"
done
```

### Rollback

If an update introduces a regression, restore the previous binaries immediately:

```bash
sudo deka-update --rollback
```
