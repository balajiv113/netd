#!/bin/bash
# Builds what the Go packages bring along: netd for each platform in go/bin, and
# libnetdvz.dylib in go/vz. Run it on a Mac with the SDK of macOS 27 after
# changes to netd, and commit the result. Needs rustup.
#   go/build.sh          build all
#   go/build.sh --check  whether they were built from the sources as they are
set -euo pipefail
cd "$(dirname "$0")/.."
sources() { git ls-files Cargo.lock Cargo.toml crates/netd crates/netd-common hooks/vz go/build.sh | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | cut -c1-64; }
if [ "${1:-}" = --check ]; then
  [ "$(sources)" = "$(cat go/bin/SOURCES)" ] || { echo "go/bin is older than netd: run go/build.sh"; exit 1; }
  exit
fi
T=${CARGO_TARGET_DIR:-$PWD/target}
# Nothing about this computer gets into the programs.
export RUSTFLAGS="--remap-path-prefix=$PWD=netd --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=$(rustc --print sysroot)=rust -Cstrip=symbols"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export MACOSX_DEPLOYMENT_TARGET=13.0
build() { # target name
  rustup -q target add "$1"
  cargo build --release -q -p netd --target "$1"
  gzip -9nc "$T/$1/release/netd" > "go/bin/$2.gz"
}
build x86_64-unknown-linux-musl linux-amd64
build aarch64-unknown-linux-musl linux-arm64
build x86_64-apple-darwin darwin-amd64
build aarch64-apple-darwin darwin-arm64
LIBNETD=$T/aarch64-apple-darwin/release/libnetd.a hooks/vz/build.sh "$T/libnetdvz.dylib" >/dev/null
gzip -9nc "$T/libnetdvz.dylib" > go/vz/libnetdvz.dylib.gz
if grep -alq -e "$HOME" -e "$PWD" "$T"/*/release/netd "$T/libnetdvz.dylib"; then echo "a path of this computer is in a program"; exit 1; fi
sources > go/bin/SOURCES
ls -l go/bin go/vz/*.gz
