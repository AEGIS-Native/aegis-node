#!/bin/sh
set -eu
cd "$(dirname "$0")"
rustc --edition 2021 --target wasm32-unknown-unknown --crate-type cdylib -C opt-level=3 -C panic=abort -C strip=symbols -C link-arg=--max-memory=2097152 codes.rs -o "${1:-codes.wasm}"
