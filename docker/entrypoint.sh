#!/usr/bin/env bash
set -euo pipefail

MODE="${FA_MODE:-api}"
WORKDIR="${FA_WORKDIR:-/work}"
RUNS_DIR="${FA_RUNS_DIR:-${WORKDIR}/runs}"

# Ensure workspace directories exist
mkdir -p "${RUNS_DIR}"

case "${MODE}" in
api)
  HOST="${FA_API_HOST:-0.0.0.0}"
  PORT="${PORT:-${FA_API_PORT:-8080}}"
  WORKERS="${FA_API_WORKERS:-2}"

  if [ "${FA_ENV:-production}" = "development" ]; then
    echo "[entrypoint] Starting FastAPI in DEVELOPMENT mode (hot-reload enabled) on ${HOST}:${PORT}"
    exec uvicorn firmware_analyzer.api.main:app \
      --host "${HOST}" \
      --port "${PORT}" \
      --reload \
      --reload-dir /app/src
  else
    echo "[entrypoint] Starting FastAPI in PRODUCTION mode (${WORKERS} workers) on ${HOST}:${PORT}"
    exec uvicorn firmware_analyzer.api.main:app \
      --host "${HOST}" \
      --port "${PORT}" \
      --workers "${WORKERS}" \
      --proxy-headers
  fi
  ;;

all)
  HOST="${FA_API_HOST:-0.0.0.0}"
  PORT="${PORT:-${FA_API_PORT:-8080}}"
  QUEUE="${FA_QUEUE_NAME:-firmware-analyzer}"
  echo "[entrypoint] Starting embedded RQ Worker on queue '${QUEUE}' + FastAPI on ${HOST}:${PORT}"
  python -m firmware_analyzer.api.worker &
  WORKER_PID=$!
  trap 'kill -TERM "$WORKER_PID" 2>/dev/null || true' EXIT INT TERM
  exec uvicorn firmware_analyzer.api.main:app \
    --host "${HOST}" \
    --port "${PORT}" \
    --workers 1 \
    --proxy-headers
  ;;

worker)
  QUEUE="${FA_QUEUE_NAME:-firmware-analyzer}"
  if [ "${FA_ENV:-production}" = "development" ]; then
    echo "[entrypoint] Starting RQ Worker in DEVELOPMENT mode (watchfiles hot-reload enabled) on queue '${QUEUE}'"
    exec watchfiles --filter python "python -m firmware_analyzer.api.worker" /app/src
  else
    echo "[entrypoint] Starting RQ Worker listening on queue '${QUEUE}'"
    exec python -m firmware_analyzer.api.worker
  fi
  ;;

cli)
  exec fa "$@"
  ;;

shell)
  exec /bin/bash "$@"
  ;;

*)
  echo "[entrypoint] ERROR: Unknown FA_MODE='${MODE}'. Expected: api | all | worker | cli | shell" >&2
  exit 1
  ;;
esac
