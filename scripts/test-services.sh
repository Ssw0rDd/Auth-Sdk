#!/usr/bin/env sh
# Sobe, derruba ou mostra as variáveis dos serviços de teste (PostgreSQL e Redis).
#
#   scripts/test-services.sh up       sobe e espera o healthcheck
#   scripts/test-services.sh down     derruba e apaga os dados
#   scripts/test-services.sh reset    down + up
#   scripts/test-services.sh env      imprime os exports para os testes
#
# Uso típico:
#   scripts/test-services.sh up && eval "$(scripts/test-services.sh env)"
#   cargo test --locked -p sdk-auth-postgres -- --include-ignored
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compose="docker compose -f $root/docker-compose.test.yml"

print_env() {
  echo "export SDK_AUTH_TEST_POSTGRES_URL=postgres://sdk_auth:sdk_auth_test@127.0.0.1:5433/sdk_auth"
  echo "export SDK_AUTH_TEST_REDIS_URL=redis://127.0.0.1:6380/0"
  echo "export SDK_AUTH_REQUIRE_SERVICES=1"
}

case "${1:-}" in
  up) $compose up --detach --wait ;;
  down) $compose down --volumes --remove-orphans ;;
  reset)
    $compose down --volumes --remove-orphans
    $compose up --detach --wait
    ;;
  env) print_env ;;
  *)
    echo "uso: $0 up|down|reset|env" >&2
    exit 2
    ;;
esac
