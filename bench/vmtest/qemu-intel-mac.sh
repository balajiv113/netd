#!/bin/bash
# Builds an unmodified QEMU release for Intel Macs, which Homebrew has no
# binaries for anymore, with little more than what vz.sh needs. Takes minutes;
# CI keeps the result.
#   bench/vmtest/qemu-intel-mac.sh DIR    makes DIR/bin/qemu-system-x86_64
set -euo pipefail
D=$1; case $D in /*) ;; *) D=$PWD/$D ;; esac
W=$(mktemp -d)
get() { curl -fsSL --retry 3 -o "$W/$1" "$2"; echo "$3  $W/$1" | shasum -a 256 -c - >/dev/null; }
get qemu.tar.xz https://download.qemu.org/qemu-11.2.0.tar.xz baae6eac4a6dbeffaff194e23f0fe7f72514480071bb2d0f0e9b70c3b4aaded5 &
get micromamba https://github.com/mamba-org/micromamba-releases/releases/download/2.10.0-1/micromamba-osx-64 0d6a447ffb45a422089b10da0ee284a975e3c511e8445d561ce527626c542324
wait $!
chmod +x "$W/micromamba"
MAMBA_ROOT_PREFIX=$W/mamba "$W/micromamba" create -y -q -p "$D" -c conda-forge --override-channels glib=2.90 pkg-config ninja python=3.13
tar xf "$W/qemu.tar.xz" -C "$W"
mkdir "$W/build"; cd "$W/build"
PATH=$D/bin:$PATH PKG_CONFIG_PATH=$D/lib/pkgconfig ../qemu-11.2.0/configure --prefix="$D" --python="$D/bin/python3" \
  --target-list=x86_64-softmmu --without-default-features --enable-hvf --extra-ldflags="-Wl,-rpath,$D/lib" >configure.log 2>&1 ||
  { tail -40 configure.log; exit 1; }
"$D/bin/ninja" >build.log 2>&1 || { grep -A15 -m3 -E 'FAILED|error:' build.log; exit 1; }
"$D/bin/ninja" install >/dev/null
rm -rf "$W"
"$D/bin/qemu-system-x86_64" --version
