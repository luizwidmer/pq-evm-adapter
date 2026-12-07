# SPDX-License-Identifier: UNLICENSED
param(
    [Parameter(Mandatory)] [string]$GoExe,
    [switch]$SkipAdapterReplay
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$pin = '1df30b18d9ed35ee9d28ffd4648442c2204554ad'
$project = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$go = (Get-Command $GoExe -ErrorAction Stop).Source
$work = Join-Path ([IO.Path]::GetTempPath()) ('pq-boolean-eip-' + [guid]::NewGuid())
[IO.Directory]::CreateDirectory($work) | Out-Null
$checkout = Join-Path $work 'geth'
git init --quiet $checkout
git -C $checkout fetch --quiet --depth 1 https://github.com/ethereum/go-ethereum.git $pin
git -C $checkout -c advice.detachedHead=false checkout --quiet FETCH_HEAD
if ((git -C $checkout rev-parse HEAD) -ne $pin) { throw 'Unexpected Geth revision.' }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'geth-local-prices.go.txt') -Destination (Join-Path $checkout 'core/vm/pq_boolean_lab.go')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'geth-validation.go.txt') -Destination (Join-Path $checkout 'core/vm/runtime/pq_boolean_lab_test.go')
$names = @('PQ_BOOLEAN_FIXTURES','PQ_EIP_REPLAY_DIR','GOCACHE','GOPATH','GOTOOLCHAIN','GOMAXPROCS','CGO_ENABLED')
$prior = @{}
foreach ($name in $names) { $prior[$name] = [Environment]::GetEnvironmentVariable($name) }
try {
    $env:PQ_BOOLEAN_FIXTURES = Join-Path $work 'cases.json'
    node (Join-Path $PSScriptRoot 'fixtures.mjs') $env:PQ_BOOLEAN_FIXTURES
    $env:PQ_EIP_REPLAY_DIR = $null
    if (!$SkipAdapterReplay) {
        $env:PQ_EIP_REPLAY_DIR = Join-Path $work 'replays'
        [IO.Directory]::CreateDirectory($env:PQ_EIP_REPLAY_DIR) | Out-Null
        Push-Location -LiteralPath $project
        try {
            node --no-wasm-tier-up --test "--test-name-pattern=registered ML-DSA-87|hash-based SLH-DSA" test/adapter.test.mjs
        } finally { Pop-Location }
    }
    $env:GOCACHE = Join-Path $work 'gocache'
    $env:GOPATH = Join-Path $work 'gopath'
    $env:GOTOOLCHAIN = 'local'
    $env:GOMAXPROCS = '6'
    $env:CGO_ENABLED = '0'
    Push-Location -LiteralPath $checkout
    try {
        & $go test -count=1 -v -run '^TestPQBoolean(Schedule|AdapterReplay)$' ./core/vm/runtime
        & $go test -run '^$' -bench '^BenchmarkPQBooleanStock$' -benchtime=100ms -count=5 ./core/vm/runtime
    } finally { Pop-Location }
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name,$prior[$name]) }
    Write-Host "Temporary fixture and benchmark directory: $work"
}
