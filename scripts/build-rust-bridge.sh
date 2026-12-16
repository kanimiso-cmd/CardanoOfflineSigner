#!/bin/bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
target_dir="$root/rust/target"
framework="$root/CardanoRustBridge 2.xcframework"
staging="$(mktemp -d "$root/.bridge-build.XXXXXX")"
trap 'rm -rf -- "$staging"' EXIT

# Keep developer-specific source paths out of the libraries.
flags="${CARGO_ENCODED_RUSTFLAGS:-}"
if [[ -n "$flags" ]]; then flags+=$'\x1f'; fi
flags+="--remap-path-prefix=$root=CardanoOfflineSigner"
flags+=$'\x1f'"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=cargo-registry"
export CARGO_ENCODED_RUSTFLAGS="$flags"

for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    cargo build --locked --release --manifest-path "$root/rust/Cargo.toml" \
        --target-dir "$target_dir" --target "$target" "$@"
done

xcodebuild -create-xcframework \
    -library "$target_dir/aarch64-apple-ios/release/libcardano_ios_bridge.a" -headers "$root/rust/include" \
    -library "$target_dir/aarch64-apple-ios-sim/release/libcardano_ios_bridge.a" -headers "$root/rust/include" \
    -output "$staging/bridge.xcframework"

if [[ -e "$framework" ]]; then mv -- "$framework" "$staging/previous.xcframework"; fi
if ! mv -- "$staging/bridge.xcframework" "$framework"; then
    if [[ -e "$staging/previous.xcframework" ]]; then mv -- "$staging/previous.xcframework" "$framework"; fi
    exit 1
fi
