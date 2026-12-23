#!/bin/bash
# netvm.sh for a Mac: two guests of Apple's Virtualization framework on
# `netd --net-dgram`. Make the guest's initrd on Linux first:
#   INITRD_OUT=initrd.gz bench/vmtest/netvm.sh
#   KERNEL=Image INITRD=initrd.gz bench/vmtest/vz.sh
# With ROUNDS=n one guest measures speeds n times, and nothing else is tested.
# NETD is another build to test.
# LINK=hook uses `--net-vz` and hooks/vz instead, on macOS 27.
# LINK=vhost and LINK=stream boot the guests with QEMU ($QEMU) on
# `--vhost-user-net` (see hooks/qemu) and `--net-stream`.
# VCPUS (2) is the size of the guests, APPEND goes to their command line.
# KERNEL is an uncompressed arm64 kernel with virtio-pci, -net and -console.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${KERNEL:?}" "${INITRD:?}"
SECS=${SECS:-3}
cargo build --release -q --manifest-path "$ROOT/Cargo.toml" -p netd -p nbench
N=${CARGO_TARGET_DIR:-$ROOT/target}/release
W=$(mktemp -d /tmp/netd-vz.XXXXXX)
cat > "$W/e.plist" <<'EOS'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>
EOS
LINK=${LINK:-dgram}
QEMU=${QEMU:-qemu-system-aarch64}
case $LINK in hook) O=--net-vz ;; vhost) O=--vhost-user-net ;; *) O=--net-$LINK ;; esac
clang -O2 -Wall -fobjc-arc -c -o "$W/hook.o" "$ROOT/hooks/vz/netd_vz.m"
swiftc -O -o "$W/vzguest" -import-objc-header "$ROOT/hooks/vz/netd_vz.h" "$ROOT/bench/vmtest/vzguest.swift" "$W/hook.o"
codesign -s - --entitlements "$W/e.plist" "$W/vzguest" 2>/dev/null
mkdir "$W/www"; echo small-file > "$W/www/small"
head -c 20000000 /dev/urandom > "$W/www/blob"; SUM=$(md5 -q "$W/www/blob")
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
python3 -B "$ROOT/bench/vmtest/host.py" "$W/www" >"$W/host.log" 2>&1 & PIDS+=($!)
"$N/nbench" server 127.0.0.1:7000 >"$W/nb.log" 2>&1 & PIDS+=($!)
sleep 0.5
host() { echo "VZ: host $*"; }
if [ -z "${NO_HOST:-}" ]; then
  for t in "up1 up 1" "down1 down 1" "up4 up 4" "down4 down 4"; do
    set -- $t; host "$1 $("$N/nbench" "$2" 127.0.0.1:7000 "$SECS" "$3")"
  done
  host "rr $("$N/nbench" rr 127.0.0.1:7000 2000)"
  host "crr $("$N/nbench" crr 127.0.0.1:7000 2)"
fi
NETD_STATS=1 "${NETD:-$N/netd}" $O "$W/a.sock" $O "$W/b.sock" --dns 127.0.0.1:7053 \
  --forward 127.0.0.1:15302=192.168.5.16:7000 >"$W/netd.log" 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [ -S "$W/a.sock" ] && [ -S "$W/b.sock" ] && break; sleep 0.1; done
guest() { # role mac
  local args="rdinit=/init quiet tool=nbench role=$1 secs=$SECS blob=$SUM${ROUNDS:+ rounds=$ROUNDS}${APPEND:+ $APPEND}" dev= tx=256 # the most for other links
  case $LINK in
    vhost) dev="-chardev socket,id=c0,path=$W/$1.sock -netdev vhost-user,id=n0,chardev=c0" tx=1024 ;;
    stream) dev="-netdev stream,id=n0,addr.type=unix,addr.path=$W/$1.sock" ;;
  esac
  [ -z "$dev" ] || exec "$QEMU" -M virt,memory-backend=mem -accel hvf -cpu host -smp "${VCPUS:-2}" -m 1G -nodefaults -nographic -serial stdio \
    -object memory-backend-shm,id=mem,size=1G,share=on $dev -device "virtio-net-pci,netdev=n0,mac=$2,rx_queue_size=1024,tx_queue_size=$tx,romfile=" \
    -kernel "$KERNEL" -initrd "$INITRD" -append "console=ttyAMA0 $args" >"$W/$1.log" 2>&1 </dev/null
  exec "$W/vzguest" "$KERNEL" "$INITRD" "console=hvc0 $args" \
    "$2" "$W/$1.sock" "$([ $LINK = hook ] && echo hook || echo "$W/$1-vm.sock")" >"$W/$1.log" 2>&1
}
[ -n "${ROUNDS:-}" ] || { guest b 52:54:00:00:00:0b & PIDS+=($!); }
guest a 52:54:00:00:00:0a & PIDS+=($!); A=$!
for _ in $(seq "${TIMEOUT:-90}"); do kill -0 $A 2>/dev/null || break; sleep 1; done
[ -z "${ROUNDS:-}" ] || { tr -d '\r' < "$W/a.log" | grep perf; echo "logs: $W"; exit; }
{ ! grep -q DONE "$W/a.log" || host "to guest b $("$N/nbench" up 127.0.0.1:15302 "$SECS")"; } > "$W/fwd.txt" 2>&1 || true
{ cat "$W/a.log" "$W/fwd.txt"; grep -v 'netd: stats' "$W/netd.log"; } | tr -d '\r' | tee "$W/out.txt"
echo "logs: $W"
if grep -q DONE "$W/out.txt" && ! grep -qE 'FAIL|error' <(grep -v refused "$W/out.txt" | sed 's/"errors":0//'); then echo "VZ: PASS"; else echo "VZ: FAIL"; exit 1; fi
