#!/usr/bin/env bash
# NV patch D: the fips library builds for the phones Nostr Vault embeds it in.
# iOS takes the app-owned TUN stubs and the native datagram API (macOS arms);
# Android takes the native datagram API (Linux arms). Upstream master fails the
# iOS build without the patch (`platform` unresolved in ipv6tun/tun.rs).
#
# Needs: rustup targets aarch64-apple-ios + aarch64-linux-android, Xcode, and
# an Android NDK (ANDROID_NDK_HOME, or the newest under ~/Library/Android/sdk/ndk).
set -euo pipefail
cd "$(dirname "$0")/.."

cargo check -p fips-mesh --lib --target aarch64-apple-ios

ndk="${ANDROID_NDK_HOME:-$(ls -d "$HOME"/Library/Android/sdk/ndk/* 2>/dev/null | sort -V | tail -1)}"
[ -d "$ndk" ] || { echo "no Android NDK found; set ANDROID_NDK_HOME" >&2; exit 1; }
bin=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -1)
CC_aarch64_linux_android="$bin/aarch64-linux-android26-clang" \
AR_aarch64_linux_android="$bin/llvm-ar" \
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android26-clang" \
  cargo check -p fips-mesh --lib --target aarch64-linux-android

echo "mobile build check: OK (aarch64-apple-ios, aarch64-linux-android)"
