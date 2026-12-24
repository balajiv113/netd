#!/bin/bash
# Downloads the guest that netvm.sh boots by default on x86: Ubuntu's kernel and a
# static busybox. Needs: curl, dpkg-deb.
set -euo pipefail
KVER=${KVER:-6.8.0-147}
C=${VMTEST_CACHE:-$HOME/.cache/netd-vmtest}
mkdir -p "$C"
fetch() { # directory of the archive, package
  local f d
  # apt needs no directory listing, which the archive may refuse, but only
  # knows current versions, and only suits x86 Debian/Ubuntu hosts.
  if [ "$(dpkg --print-architecture 2>/dev/null)" = amd64 ]; then
    d=$(mktemp -d)
    if (cd "$d" && apt-get download -qq "$2" >/dev/null 2>&1); then
      dpkg-deb -x "$d"/*.deb "$C/x"; rm -r "$d"; return
    fi
    rm -r "$d"
  fi
  f=$(curl -fsS "http://archive.ubuntu.com/ubuntu/pool/$1/" | grep -o "\"$2_[^\"]*_amd64.deb\"" | tr -d '"' | sort -V | tail -1)
  [ -f "$C/$f" ] || curl -fsSo "$C/$f" "http://archive.ubuntu.com/ubuntu/pool/$1/$f"
  dpkg-deb -x "$C/$f" "$C/x"
}
[ -f "$C/x/boot/vmlinuz-$KVER-generic" ] || fetch main/l/linux "linux-image-unsigned-$KVER-generic"
[ -f "$C/x/usr/bin/busybox" ] || fetch main/b/busybox busybox-static
