# Sobe, derruba ou mostra as variáveis dos serviços de teste (PostgreSQL e Redis).
#
#   scripts\test-services.ps1 up       sobe e espera o healthcheck
#   scripts\test-services.ps1 down     derruba e apaga os dados
#   scripts\test-services.ps1 reset    down + up
#   scripts\test-services.ps1 env      define as variáveis na sessão atual
#
# Uso típico:
#   . scripts\test-services.ps1 up; . scripts\test-services.ps1 env
#   cargo test --locked -j 2 -p sdk-auth-postgres -- --include-ignored
param([Parameter(Mandatory = $true)][ValidateSet('up', 'down', 'reset', 'env')][string]$Command)

$ErrorActionPreference = 'Stop'
$file = Join-Path (Split-Path -Parent $PSScriptRoot) 'docker-compose.test.yml'

function Invoke-Compose {
    param([string[]]$Arguments)
    & docker compose -f $file @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($Arguments -join ' ') falhou ($LASTEXITCODE)" }
}

switch ($Command) {
    'up' { Invoke-Compose @('up', '--detach', '--wait') }
    'down' { Invoke-Compose @('down', '--volumes', '--remove-orphans') }
    'reset' {
        Invoke-Compose @('down', '--volumes', '--remove-orphans')
        Invoke-Compose @('up', '--detach', '--wait')
    }
    'env' {
        $env:SDK_AUTH_TEST_POSTGRES_URL = 'postgres://sdk_auth:sdk_auth_test@127.0.0.1:5433/sdk_auth'
        $env:SDK_AUTH_TEST_REDIS_URL = 'redis://127.0.0.1:6380/0'
        $env:SDK_AUTH_REQUIRE_SERVICES = '1'
        Write-Output 'SDK_AUTH_TEST_POSTGRES_URL, SDK_AUTH_TEST_REDIS_URL e SDK_AUTH_REQUIRE_SERVICES definidos nesta sessão.'
    }
}
