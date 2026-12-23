#!/bin/bash
# Builds OUT (libnetdvz.dylib): the card for Apple's Virtualization framework
# and netd itself in one library, which programs in any language can load.
# go/vz does. Needs cargo, and the SDK of macOS 27.
#   hooks/vz/build.sh [OUT]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T=${CARGO_TARGET_DIR:-$ROOT/target}/release
OUT=${1:-$T/libnetdvz.dylib}
# $LIBNETD is another build of netd's library.
[ -n "${LIBNETD:-}" ] || { cargo build --release -q --manifest-path "$ROOT/Cargo.toml" -p netd; LIBNETD=$T/libnetd.a; }
clang -dynamiclib -O2 -Wall -fobjc-arc -mmacosx-version-min=13.0 -install_name @rpath/libnetdvz.dylib -Wl,-dead_strip \
  -Wl,-exported_symbol,'_netd_*' -Wl,-u,_netd_start -Wl,-u,_netd_call -Wl,-u,_netd_free \
  -o "$OUT" "$ROOT/hooks/vz/netd_vz.m" "$ROOT/hooks/vz/netd_vz_core.c" "$LIBNETD" -framework Foundation -framework Virtualization
strip -x "$OUT" 2>/dev/null
codesign -f -s - "$OUT" 2>/dev/null
echo "$OUT"
