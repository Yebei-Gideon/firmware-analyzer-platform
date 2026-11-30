#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://localhost:8080}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== 1. Checking API Liveness & Readiness (Redis + RustFS) ==="
curl -fsS "${BASE_URL}/healthz" | jq .
curl -fsS "${BASE_URL}/readyz" | jq .

echo "=== 2. Building Synthetic SquashFS Firmware Sample ==="
mkdir -p "${TMP_DIR}/rootfs/etc" "${TMP_DIR}/rootfs/usr/lib/opkg"
echo "OpenWrt 23.05.2" >"${TMP_DIR}/rootfs/etc/openwrt_release"
cat <<'EOF' >"${TMP_DIR}/rootfs/usr/lib/opkg/status"
Package: openssl
Version: 3.0.12-1
Status: install user installed
EOF

# Build sample.bin using mksquashfs inside the worker container
docker compose -f docker/compose.yml exec -T worker \
  bash -c "mkdir -p /tmp/sq/etc && echo 'OpenWrt 23.05' > /tmp/sq/etc/release && mksquashfs /tmp/sq /tmp/sample.bin -noappend -quiet"
docker compose -f docker/compose.yml cp worker:/tmp/sample.bin "${TMP_DIR}/sample.bin"

echo "=== 3. Submitting Firmware Binary to POST /v1/analyses ==="
SUBMIT_RESP=$(curl -fsS -X POST "${BASE_URL}/v1/analyses" -F "firmware=@${TMP_DIR}/sample.bin")
echo "${SUBMIT_RESP}" | jq .
RUN_ID=$(echo "${SUBMIT_RESP}" | jq -r '.run_id')

echo "=== 4. Polling Run Status for run_id=${RUN_ID} ==="
for i in $(seq 1 20); do
  STATUS_RESP=$(curl -fsS "${BASE_URL}/v1/analyses/${RUN_ID}")
  STATUS=$(echo "${STATUS_RESP}" | jq -r '.status')
  echo "  Attempt ${i}: status=${STATUS}"
  if [ "${STATUS}" = "SUCCEEDED" ]; then
    break
  elif [ "${STATUS}" = "FAILED" ]; then
    echo "Run failed:"
    echo "${STATUS_RESP}" | jq .
    exit 1
  fi
  sleep 1
done

echo "=== 5. Downloading result.json via RustFS Presigned 302 Redirect ==="
curl -fsSL "${BASE_URL}/v1/analyses/${RUN_ID}/artifacts/result.json" -o "${TMP_DIR}/result.json"
cat "${TMP_DIR}/result.json" | jq .

echo "=== Smoke Test PASSED ==="
