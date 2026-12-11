$ErrorActionPreference = "Stop"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker is not installed or not on PATH. Start Docker Desktop (Linux containers) to run Kani locally on Windows."
}

$repo = (Resolve-Path "$PSScriptRoot\..").Path
Write-Host "Running Kani formal verification inside Ubuntu container against $repo ..."

docker run --rm -v "${repo}:/work" -w /work rustlang/rust:nightly-bookworm bash -c @"
set -euo pipefail
cargo install --locked kani-verifier
cargo kani setup
cargo kani -p ipstack
cargo kani --no-default-features --lib
"@
