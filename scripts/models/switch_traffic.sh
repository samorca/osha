#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE=(docker compose --project-name "${OSHA_ROLLOUT_PROJECT:-osha-rollout}"
    --project-directory "$ROOT/infra/docker"
    -f "$ROOT/infra/docker/compose-rollout.yaml")
if [[ -f "$ROOT/.env" ]]; then
    COMPOSE+=(--env-file "$ROOT/.env")
fi

case "${1:-}" in
    green)
        "${COMPOSE[@]}" --profile candidate exec -T green-api \
            python -m src.training.compare_models verify-serving \
            --report /run/osha/comparison.json
        ;;
    blue)
        ;;
    *)
        echo "Usage: bash scripts/models/switch_traffic.sh blue|green" >&2
        exit 2
        ;;
esac

"${COMPOSE[@]}" exec -T gateway sh /opt/osha/rollout/gateway.sh "$1"
