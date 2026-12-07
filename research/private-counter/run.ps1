# SPDX-License-Identifier: UNLICENSED
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$pin = 'c924b32d5ed3ae0162373ce365374b427e9503ae'
$checkout = Join-Path ([IO.Path]::GetTempPath()) ('pq-binius-counter-' + [guid]::NewGuid())
git init --quiet $checkout
git -C $checkout fetch --quiet --depth 1 https://github.com/binius-zk/binius64.git $pin
git -C $checkout -c advice.detachedHead=false checkout --quiet FETCH_HEAD
if ((git -C $checkout rev-parse HEAD) -ne $pin) { throw 'Binius64 checkout did not match the pin.' }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'binius_counter.rs') -Destination (Join-Path $checkout 'crates/prover/tests/pq_counter_zk.rs')
$fixture = node (Join-Path $PSScriptRoot 'batch-fixture.mjs')
[IO.File]::WriteAllText((Join-Path $checkout 'crates/prover/tests/pq_counter_batch.fixture'), ($fixture -join [char]10) + [char]10)
$priorCargoHome = $env:CARGO_HOME
Push-Location -LiteralPath $checkout
try {
    $env:CARGO_HOME = Join-Path $checkout '.cargo-cache'
    cargo +1.95.0 generate-lockfile
    Get-FileHash -Algorithm SHA256 -LiteralPath 'Cargo.lock'
    cargo +1.95.0 test --locked -p binius-prover --release --test pq_counter_zk -- --nocapture
} finally {
    Pop-Location
    $env:CARGO_HOME = $priorCargoHome
    Write-Host "Test checkout: $checkout"
}
