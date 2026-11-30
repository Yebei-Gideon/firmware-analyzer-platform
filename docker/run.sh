#!/bin/sh
#
# Manage the Firmware Analyzer Platform stack (api, worker, redis, rustfs).
# Switching environments updates symlinks in docker/:
#   docker/compose.yml -> compose.dev.yml | compose.prod.yml
#   docker/.env        -> .env.dev        | .env.prod
#

set -e

cd "$(dirname "$0")"

link_if_present() {
  target="$1"
  link="$2"
  if [ -e "$target" ]; then
    ln -sfn "$(basename "$target")" "$link"
    echo "  ✓ Updated docker/$link -> $(basename "$target")"
  else
    echo "  ⚠ Warning: docker/$target not found" >&2
  fi
}

switch_env() {
  sub="${1:-}"
  case "$sub" in
  --dev | dev)
    echo "==> Switching Firmware Analyzer environment to DEVELOPMENT..."
    link_if_present "compose.dev.yml" "compose.yml"
    link_if_present ".env.dev" ".env"
    echo "✓ Active environment: DEVELOPMENT"
    ;;
  --prod | prod)
    echo "==> Switching Firmware Analyzer environment to PRODUCTION..."
    link_if_present "compose.prod.yml" "compose.yml"
    link_if_present ".env.prod" ".env"
    echo "✓ Active environment: PRODUCTION"
    ;;
  *)
    echo "Usage: $(basename "$0") env [--dev | --prod]" >&2
    exit 1
    ;;
  esac
}

current_env() {
  if [ -L "compose.yml" ]; then
    echo "  compose.yml -> $(readlink compose.yml)"
  else
    echo "  compose.yml -> (not symlinked)"
  fi
  if [ -L ".env" ]; then
    echo "  .env        -> $(readlink .env)"
  else
    echo "  .env        -> (not symlinked)"
  fi
}

# Helper to extract --watch / -w flag from positional arguments
WATCH_MODE=false
FILTERED_ARGS=""
parse_watch_flag() {
  WATCH_MODE=false
  FILTERED_ARGS=""
  for arg in "$@"; do
    if [ "$arg" = "--watch" ] || [ "$arg" = "-w" ]; then
      WATCH_MODE=true
    else
      FILTERED_ARGS="$FILTERED_ARGS $arg"
    fi
  done
}

run_recreate() {
  parse_watch_flag "$@"
  if [ "$WATCH_MODE" = true ]; then
    # shellcheck disable=SC2086
    docker compose up -d --wait --build --force-recreate $FILTERED_ARGS
    echo "==> Starting Docker Compose WATCH mode..."
    # shellcheck disable=SC2086
    exec docker compose watch $FILTERED_ARGS
  else
    exec docker compose up -d --wait --build --force-recreate "$@"
  fi
}

CMD="${1:-help}"
[ "$#" -gt 0 ] && shift

case "$CMD" in
# =========================================================================
# Environment Management
# =========================================================================
env)
  if [ $# -eq 0 ]; then
    current_env
  else
    switch_env "$@"
  fi
  ;;

dev)
  parse_watch_flag "$@"
  switch_env --dev
  if [ "$WATCH_MODE" = true ]; then
    echo "==> Recreating DEV stack and starting WATCH mode..."
    # shellcheck disable=SC2086
    docker compose up -d --wait --build --force-recreate $FILTERED_ARGS
    # shellcheck disable=SC2086
    exec docker compose watch $FILTERED_ARGS
  else
    run_recreate "$@"
  fi
  ;;

dev-watch)
  switch_env --dev
  echo "==> Recreating DEV stack and starting WATCH mode..."
  docker compose up -d --wait --build --force-recreate "$@"
  exec docker compose watch "$@"
  ;;

prod)
  switch_env --prod
  run_recreate "$@"
  ;;

# =========================================================================
# Lifecycle & Stack Commands (Up / Down / Recreate / Watch)
# =========================================================================
start | up)
  parse_watch_flag "$@"
  if [ "$WATCH_MODE" = true ]; then
    # shellcheck disable=SC2086
    docker compose up -d --wait --build $FILTERED_ARGS
    echo "==> Starting Docker Compose WATCH mode..."
    # shellcheck disable=SC2086
    exec docker compose watch $FILTERED_ARGS
  else
    exec docker compose up -d --wait --build "$@"
  fi
  ;;
up-no-build)
  parse_watch_flag "$@"
  if [ "$WATCH_MODE" = true ]; then
    # shellcheck disable=SC2086
    docker compose up -d --wait $FILTERED_ARGS
    echo "==> Starting Docker Compose WATCH mode..."
    # shellcheck disable=SC2086
    exec docker compose watch $FILTERED_ARGS
  else
    exec docker compose up -d --wait "$@"
  fi
  ;;
watch)
  echo "==> Starting Docker Compose WATCH mode..."
  exec docker compose watch "$@"
  ;;
stop | down)
  exec docker compose down "$@"
  ;;
down-volumes | down-v)
  exec docker compose down -v "$@"
  ;;
down-all)
  echo "==> Stopping containers, removing volumes, orphans, and local images..."
  exec docker compose down --rmi all -v --remove-orphans "$@"
  ;;
restart)
  parse_watch_flag "$@"
  if [ "$WATCH_MODE" = true ]; then
    # shellcheck disable=SC2086
    docker compose restart $FILTERED_ARGS
    echo "==> Starting Docker Compose WATCH mode..."
    # shellcheck disable=SC2086
    exec docker compose watch $FILTERED_ARGS
  else
    exec docker compose restart "$@"
  fi
  ;;
recreate)
  run_recreate "$@"
  ;;
api | worker | web | redis | rustfs | rustfs-init)
  parse_watch_flag "$@"
  if [ "$WATCH_MODE" = true ]; then
    # shellcheck disable=SC2086
    docker compose up -d --wait --build "$CMD" $FILTERED_ARGS
    echo "==> Starting Docker Compose WATCH mode for $CMD..."
    # shellcheck disable=SC2086
    exec docker compose watch "$CMD" $FILTERED_ARGS
  else
    exec docker compose up -d --wait --build "$CMD" "$@"
  fi
  ;;
create)
  exec docker compose create "$@"
  ;;
start-containers)
  exec docker compose start "$@"
  ;;
stop-containers)
  exec docker compose stop "$@"
  ;;
pause)
  exec docker compose pause "$@"
  ;;
unpause)
  exec docker compose unpause "$@"
  ;;
kill)
  exec docker compose kill "$@"
  ;;

# =========================================================================
# Build & Image Management
# =========================================================================
build)
  exec docker compose build "$@"
  ;;
build-no-cache)
  exec docker compose build --no-cache "$@"
  ;;
pull)
  exec docker compose pull "$@"
  ;;
push)
  exec docker compose push "$@"
  ;;
images)
  exec docker compose images "$@"
  ;;

# =========================================================================
# Monitoring & Logging
# =========================================================================
status | ps)
  exec docker compose ps "$@"
  ;;
logs)
  exec docker compose logs -f "$@"
  ;;
logs-tail)
  exec docker compose logs --tail=100 -f "$@"
  ;;
logs-timestamps)
  exec docker compose logs -f --timestamps "$@"
  ;;
top)
  exec docker compose top "$@"
  ;;
stats)
  exec docker compose stats "$@"
  ;;
events)
  exec docker compose events "$@"
  ;;

# =========================================================================
# Execution, CLI & Testing Helpers
# =========================================================================
test)
  exec docker compose exec worker pytest "$@"
  ;;
lint)
  docker compose exec worker ruff check src tests
  exec docker compose exec worker mypy src
  ;;
cli)
  exec docker compose exec -e FA_MODE=cli worker fa "$@"
  ;;
exec)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") exec <service> <command>" >&2
    exit 1
  }
  exec docker compose exec "$@"
  ;;
interactive)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") interactive <service>" >&2
    exit 1
  }
  exec docker compose exec -it "$1" bash
  ;;
run)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") run <service> <command>" >&2
    exit 1
  }
  exec docker compose run --rm "$@"
  ;;
inspect)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") inspect <service> [docker-inspect-args]" >&2
    exit 1
  }
  svc="$1"
  shift
  cid=$(docker compose ps -q "$svc")
  [ -z "$cid" ] && {
    echo "Service '$svc' is not running" >&2
    exit 1
  }
  exec docker inspect "$cid" "$@"
  ;;
printenv)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") printenv <service>" >&2
    exit 1
  }
  svc="$1"
  cid=$(docker compose ps -q "$svc")
  [ -z "$cid" ] && {
    echo "Service '$svc' is not running" >&2
    exit 1
  }
  exec docker inspect --format='{{range .Config.Env}}{{println .}}{{end}}' "$cid"
  ;;
cp)
  [ $# -lt 2 ] && {
    echo "Usage: $(basename "$0") cp <src> <dest>" >&2
    echo "Examples:" >&2
    echo "  $(basename "$0") cp worker:/tmp/sample.bin /tmp/sample.bin" >&2
    echo "  $(basename "$0") cp ./firmware.bin worker:/tmp/firmware.bin" >&2
    exit 1
  }
  exec docker compose cp "$@"
  ;;
cp-from)
  [ $# -lt 3 ] && {
    echo "Usage: $(basename "$0") cp-from <service> <container_path> <host_destination>" >&2
    exit 1
  }
  svc="$1"
  cpath="$2"
  hdest="$3"
  echo "==> Copying '$cpath' from service '$svc' to local host '$hdest'..."
  exec docker compose cp "$svc:$cpath" "$hdest"
  ;;
cp-to)
  [ $# -lt 3 ] && {
    echo "Usage: $(basename "$0") cp-to <service> <host_source> <container_destination>" >&2
    exit 1
  }
  svc="$1"
  hsrc="$2"
  cdest="$3"
  echo "==> Copying local host '$hsrc' to '$cdest' in service '$svc'..."
  exec docker compose cp "$hsrc" "$svc:$cdest"
  ;;
port)
  [ $# -eq 0 ] && {
    echo "Usage: $(basename "$0") port <service> [private_port]" >&2
    exit 1
  }
  svc="$1"
  shift
  if [ $# -eq 0 ]; then
    cid=$(docker compose ps -q "$svc")
    [ -z "$cid" ] && {
      echo "Service '$svc' is not running" >&2
      exit 1
    }
    echo "==> Port mappings for service '$svc':"
    docker inspect --format='{{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}  {{$p}} -> {{range $conf}}{{.HostIp}}:{{.HostPort}} {{end}}{{else}}  {{$p}} (unmapped){{end}}{{end}}' "$cid"
  else
    exec docker compose port "$svc" "$@"
  fi
  ;;
wait)
  exec docker compose wait "$@"
  ;;

# =========================================================================
# Configuration & Validation
# =========================================================================
config | compose-config)
  exec docker compose config "$@"
  ;;

# =========================================================================
# Help Menu
# =========================================================================
help | -h | --help)
  cat <<EOF
Usage: $(basename "$0") <command> [arguments]

Environment Commands:
  env                       Show current active symlinks (compose.yml & .env)
  env --dev                 Switch docker/ symlinks to Development (.env.dev & compose.dev.yml)
  env --prod                Switch docker/ symlinks to Production (.env.prod & compose.prod.yml)

Lifecycle & Stack Commands:
  dev [--watch | -w]        Switch to dev symlinks and recreate the stack
  dev-watch                 Shortcut for 'dev --watch'
  prod                      Switch to prod symlinks and recreate the stack
  recreate [--watch | -w]   Force recreate containers and optionally attach WATCH mode
  restart [svc] [--watch]   Restart container(s) and optionally attach WATCH mode
  start | up [--watch]      Start stack and optionally attach WATCH mode
  api | worker | redis | rustfs | rustfs-init
                            Start/rebuild a single service
  watch [service]           Start Docker Compose Watch mode explicitly
  stop | down               Stop containers
  down-volumes              Stop containers and delete persistent volumes (-v)
  down-all                  Stop containers, remove volumes, orphans, and local images

Testing, Linting & CLI Commands:
  test [pytest-args]        Run pytest inside the worker container
  lint                      Run ruff and mypy inside the worker container
  cli <args>                Run the 'fa' CLI inside the worker container

File Transfer Commands:
  cp-from <svc> <cpath> <hdest>   Copy a file/directory from a container to the local host
  cp-to <svc> <hsrc> <cdest>     Copy a file/directory from the local host into a container
  cp <src> <dest>                Native Docker Compose copy

Monitoring & Logging Commands:
  status                    Show running container status (ps)
  logs [service]            Stream container logs live (logs -f)
  logs-tail                 Stream the last 100 lines of logs live
  stats                     Display live container resource usage statistics

Execution & Debugging Commands:
  exec <svc> <cmd>          Execute a command inside a running container
  interactive <svc>         Open an interactive bash shell inside a running container
  printenv <service>        Print environment variables loaded inside a container
  config                    Inspect the fully resolved Docker Compose compilation tree

EOF
  ;;
*)
  echo "Unknown command: $CMD" >&2
  echo "Run '$(basename "$0") help' for usage instructions." >&2
  exit 1
  ;;
esac
