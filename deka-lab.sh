#!/usr/bin/env bash
# Start/stop helper for the Deka-DNS local Docker lab (6 containers).
# Usage: ./deka-lab.sh {start|stop|restart|status|logs [svc]|traffic|reset}
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$ROOT/deploy/docker-lab/docker-compose.yml"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is not installed or not on PATH" >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "error: 'docker compose' plugin is not available" >&2
  exit 1
fi

dc() { docker compose -f "$COMPOSE_FILE" "$@"; }

usage() {
  cat <<EOF
Usage: $0 <command>

  start      Build and start the lab in the background
  stop       Stop and remove containers (keeps volumes)
  restart    Stop, then start again
  status     Show container status
  logs [svc] Follow logs (optionally for one service, e.g. ns1)
  traffic    Generate test DNS traffic against the lab
  reset      Stop and remove containers AND volumes (clean slate)
EOF
}

cmd="${1:-}"
case "$cmd" in
  start)
    dc up -d --build
    dc ps
    cat <<EOF

Lab is up.
  Web UI : https://localhost:18441  (admin / deka-lab-admin, DEV-ONLY)
  DNS    : dig @127.0.0.1 -p 15301 example.com
  Stop   : $0 stop
EOF
    ;;
  stop)
    dc down
    ;;
  restart)
    dc down
    dc up -d --build
    dc ps
    ;;
  status)
    dc ps
    ;;
  logs)
    shift
    dc logs -f --tail=100 "$@"
    ;;
  traffic)
    "$ROOT/deploy/docker-lab/traffic-gen.sh"
    ;;
  reset)
    dc down -v
    ;;
  -h|--help|help|"")
    usage
    [ -n "$cmd" ] || exit 2
    ;;
  *)
    echo "unknown command: $cmd" >&2
    usage >&2
    exit 2
    ;;
esac
