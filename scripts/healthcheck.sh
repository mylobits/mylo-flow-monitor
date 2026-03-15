#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${MYLO_BASE_URL:-http://127.0.0.1:5000}"

checks=(
  "/api/timeline"
  "/api/flows?after_id=0&limit=1"
  "/api/analytics/summary?window_sec=300&limit=5"
  "/api/topology/node-overrides?limit=5"
  "/static/js/dashboard.js"
  "/static/css/dashboard.css"
)

for path in "${checks[@]}"; do
  code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' "$BASE_URL$path")
  echo "$path -> $code"
  if [[ "$code" != "200" ]]; then
    echo "Health check failed on $path"
    exit 1
  fi
done

echo "Health check passed"
