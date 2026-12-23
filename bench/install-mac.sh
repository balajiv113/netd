#!/bin/bash
# QEMU and iperf3 for GitHub's Intel Macs.
#
# Homebrew has no binaries for Intel Macs anymore, and would compile QEMU and all
# it needs. So this takes its last list of packages that has them, with a Homebrew
# that accepts that list, as Lima's CI does (hack/brew-pin.sh).
set -euo pipefail
export HOMEBREW_NO_INSTALL_FROM_API=1 HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
BREW=7.0.19
CORE=4851c1f19466880a685aafb3241e4b20328a0c72 # 2026-08-27, QEMU 11.1.0
R=$(brew --repository); T=$R/Library/Taps/homebrew/homebrew-core
git -C "$R" fetch -q https://github.com/Homebrew/brew "refs/tags/$BREW:refs/tags/$BREW"
git -C "$R" checkout -q "refs/tags/$BREW"
rm -rf "$T"; git init -q "$T"
git -C "$T" fetch -q --depth=1 https://github.com/Homebrew/homebrew-core "$CORE"
git -C "$T" checkout -q -B master FETCH_HEAD
L=$(mktemp)
brew install qemu iperf3 >"$L" 2>&1 || { tail -80 "$L"; exit 1; }
qemu-system-x86_64 --version | head -1
