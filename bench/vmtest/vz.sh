#!/bin/bash
# netvm.sh for a Mac: two guests of Apple's Virtualization framework on
# `netd --net-dgram`. Make the guest's initrd on Linux first:
#   INITRD_OUT=initrd.gz bench/vmtest/netvm.sh
#   KERNEL=Image INITRD=initrd.gz bench/vmtest/vz.sh
# With ROUNDS=n one guest measures speeds n times, and nothing else is tested.
# NETD is another build to test.
# LINK=hook uses `--net-vz` and hooks/vz instead, on macOS 27.
# LINK=local does so with both guests and netd in one program.
# With GO=go or another go command, it uses the Go package instead, and
# LINK=spawn has it start netd as another process.
# LINK=qemu and LINK=stream boot the guests with QEMU ($QEMU) on `--net-dgram`
# and `--net-stream`.
# VCPUS (2) is the size of the guests, APPEND goes to their command line.
# KERNEL is an uncompressed arm64 kernel with virtio-pci, -net and -console.
# On an Intel Mac, only the two with QEMU work, with any x86 kernel.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${KERNEL:?}" "${INITRD:?}"
SECS=${SECS:-3}
[ -n "${NO_BUILD:-}" ] || cargo build --release -q --manifest-path "$ROOT/Cargo.toml" -p netd -p nbench
N=${CARGO_TARGET_DIR:-$ROOT/target}/release
ulimit -n 10240
W=$(mktemp -d /tmp/netd-vz.XXXXXX)
cat > "$W/e.plist" <<'EOS'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.virtualization</key><true/></dict></plist>
EOS
LINK=${LINK:-dgram}
case $(uname -m) in
  arm64) QEMU=${QEMU:-qemu-system-aarch64}; M=virt; CON=ttyAMA0 ;;
  *) QEMU=${QEMU:-qemu-system-x86_64}; M=q35; CON=ttyS0 ;;
esac
case $LINK in hook | local | spawn) O=--net-vz ;; qemu) O=--net-dgram ;; *) O=--net-$LINK ;; esac
if [ $LINK != qemu ] && [ $LINK != stream ]; then
clang -O2 -Wall -fobjc-arc -c -o "$W/hook.o" "$ROOT/hooks/vz/netd_vz.m"
clang -O2 -Wall -c -o "$W/core.o" "$ROOT/hooks/vz/netd_vz_core.c"
cat "$ROOT/hooks/vz/netd_vz.h" "$ROOT/crates/netd/include/netd.h" > "$W/vzguest.h"
swiftc -O -o "$W/vzguest" -import-objc-header "$W/vzguest.h" "$ROOT/bench/vmtest/vzguest.swift" "$W/hook.o" "$W/core.o" "$N/libnetd.a"
if [ -n "${GO:-}" ]; then
  export LIBNETDVZ=$W/libnetdvz.dylib
  "$ROOT/hooks/vz/build.sh" "$LIBNETDVZ"
  (cd "$ROOT/go" && "$GO" build -o "$W/vzguest" ./example/vz)
fi
codesign -f -s - --entitlements "$W/e.plist" "$W/vzguest" 2>/dev/null
fi
mkdir "$W/www"; echo small-file > "$W/www/small"
head -c 20000000 /dev/urandom > "$W/www/blob"; SUM=$(md5 -q "$W/www/blob")
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
# Should anything hang, what is known by then is worth more than waiting.
( set +e; sleep "${LIMIT:-240}" >/dev/null 2>&1
  touch "$W/hangs"
  { echo "VZ: FAIL hangs; running:"; ps -axo pid,ppid,etime,command | grep -E "$W|nbench|qemu" | grep -v grep | cut -c1-200; tail -n 15 "$W"/*.log "$W/fwd.txt" | cut -c1-300; } >&2
  pkill -P $$ ) & PIDS+=($!)
python3 -B "$ROOT/bench/vmtest/host.py" "$W/www" >"$W/host.log" 2>&1 & PIDS+=($!)
"$N/nbench" server 127.0.0.1:7000 >"$W/nb.log" 2>&1 & PIDS+=($!)
"$N/nbench" server [::1]:7000 >"$W/nb6.log" 2>&1 & PIDS+=($!)
# Another address of the host than the loopback.
PING=$(ipconfig getifaddr "$(route -n get 192.0.2.1 2>/dev/null | sed -n 's/.*interface: //p')" 2>/dev/null || true)
sleep 0.5
host() { echo "VZ: host $*"; }
if [ -z "${NO_HOST:-}" ]; then
  for t in "up1 up 1" "down1 down 1" "up4 up 4" "down4 down 4"; do
    set -- $t; host "$1 $("$N/nbench" "$2" 127.0.0.1:7000 "$SECS" "$3")"
  done
  host "rr $("$N/nbench" rr 127.0.0.1:7000 2000)"
  host "crr $("$N/nbench" crr 127.0.0.1:7000 2)"
fi
OPTIONS=($O "$W/a.sock" $O "$W/b.sock" --dns 127.0.0.1:7053 --forward 127.0.0.1:15302=192.168.5.16:7000 --control "$W/control.sock")
TOGETHER=$([[ $LINK = local || $LINK = spawn ]] && echo 1 || true)
if [ -z "$TOGETHER" ]; then
  NETD_STATS=1 "${NETD:-$N/netd}" "${OPTIONS[@]}" >"$W/netd.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 50); do [ -S "$W/a.sock" ] && [ -S "$W/b.sock" ] && break; sleep 0.1; done
fi
cmdline() { echo "rdinit=/init quiet tool=nbench role=$1 secs=$SECS blob=$SUM${PING:+ ping=$PING}${ROUNDS:+ rounds=$ROUNDS}${APPEND:+ $APPEND}"; }
guest() { # role mac
  local args dev=
  args=$(cmdline "$1")
  case $LINK in
    qemu) dev="-netdev dgram,id=n0,local.type=fd,local.str={fd}" ;;
    stream) dev="-netdev stream,id=n0,addr.type=fd,addr.str={fd}" ;;
  esac
  [ -z "$dev" ] || exec "$N/netd" --run "$W/$1.sock" -- "$QEMU" -M $M -accel hvf -cpu host -smp "${VCPUS:-2}" -m 1G -nodefaults -nographic -serial stdio \
    $dev -device "virtio-net-pci,netdev=n0,mac=$2,rx_queue_size=1024,romfile=" \
    -kernel "$KERNEL" -initrd "$INITRD" -append "console=$CON $args" >"$W/$1.log" 2>&1 </dev/null
  exec "$W/vzguest" "$KERNEL" "$INITRD" "console=hvc0 $args" \
    "$2" "$W/$1.sock" "$([ $LINK = hook ] && echo hook || echo "$W/$1-vm.sock")" - >"$W/$1.log" 2>&1
}
if [ -n "$TOGETHER" ]; then
  VMS=("console=hvc0 $(cmdline a)" 52:54:00:00:00:0a "$W/a.sock" $LINK "$W/a.log")
  [ -n "${ROUNDS:-}" ] || VMS+=("console=hvc0 $(cmdline b)" 52:54:00:00:00:0b "$W/b.sock" $LINK "$W/b.log")
  NETD_CONTROL=$W/control.sock NETD_DNS=127.0.0.1:7053 NETD_FORWARD=$([ -n "${ROUNDS:-}" ] || echo 127.0.0.1:15302=192.168.5.16:7000) \
  NETD=${NETD:-$N/netd} NETD_STATS=1 NETD_OPTIONS=$(printf '%s %s\n' "${OPTIONS[@]}") \
    "$W/vzguest" "$KERNEL" "$INITRD" "${VMS[@]}" >"$W/netd.log" 2>&1 & PIDS+=($!); A=$!
else
  [ -n "${ROUNDS:-}" ] || { guest b 52:54:00:00:00:0b & PIDS+=($!); }
  guest a 52:54:00:00:00:0a & PIDS+=($!); A=$!
fi
for _ in $(seq "${TIMEOUT:-90}"); do
  kill -0 $A 2>/dev/null && ! grep -qs "a DONE" "$W/a.log" || break
  sleep 1
done
[ -z "${ROUNDS:-}" ] || { tr -d '\r' < "$W/a.log" | grep perf; echo "logs: $W"; exit; }
{ ! grep -q DONE "$W/a.log" || host "to guest b $("$N/nbench" up 127.0.0.1:15302 "$SECS")"; } > "$W/fwd.txt" 2>&1 || true
# What changes while the guests run. The first one has ended with netd's program
# if that is the one for both.
if grep -q DONE "$W/a.log"; then
  export NETD_CONTROL=$W/control.sock
  python3 -I -B - "$N/netd" "$ROOT/bench/vmtest/udp.py" >> "$W/fwd.txt" 2>&1 <<'EOS' || echo "VZ: FAIL control" >> "$W/fwd.txt"
import socket, subprocess, sys
def netd(*args, ok=True):
    r = subprocess.run([sys.argv[1], *args], capture_output=True, text=True, timeout=30)
    assert (r.returncode == 0) == ok, (args, r.stdout, r.stderr)
    return r.stdout
vms = netd("vm", "list")
assert "vm2\t192.168.5.16\t52:54:00:00:00:0b" in vms and "\tfd6e:6574:6400::16\n" in vms, vms
netd("wait", "vm2:7000")
netd("wait", "vm2:1", "--timeout", "0.3", ok=False)
for _ in range(2):
    netd("forward", "add", "127.0.0.1:15303", "vm2:7000")
    old = socket.create_connection(("127.0.0.1", 15303), 3)
    old.sendall(b"R\0\0\0\1x")  # nbench's echo
    assert old.recv(9) == b"x"
    netd("forward", "remove", "127.0.0.1:15303")
    try:
        socket.create_connection(("127.0.0.1", 15303), 3)
        raise SystemExit("still listens")
    except ConnectionRefusedError:
        pass
    old.sendall(b"y")  # still there
    assert old.recv(9) == b"y"
netd("forward", "remove", "127.0.0.1:15303", ok=False)
netd("forward", "add", "127.0.0.1:15303/udp", "vm2:7000")
subprocess.run([sys.executable, sys.argv[2], "15303"], check=True, timeout=60)
netd("forward", "remove", "127.0.0.1:15303/udp")
# The same to its IPv6 address.
netd("wait", "[fd6e:6574:6400::16]:7000")
netd("forward", "add", "[::1]:15303", "[fd6e:6574:6400::16]:7000")
six = socket.create_connection(("::1", 15303), 3)
six.sendall(b"R\0\0\0\1x")
assert six.recv(9) == b"x"
netd("forward", "add", "127.0.0.1:15303/udp", "[fd6e:6574:6400::16]:7000")
assert netd("forward", "list").count("\tipv6\n") == 2
subprocess.run([sys.executable, sys.argv[2], "15303"], check=True, timeout=60)
print("VZ: ok forwards to an IPv6 address")
c = subprocess.run([sys.argv[1], "connect", "vm2:7000"], input=b"R\0\0\0\1z", capture_output=True, timeout=30)
assert c.stdout == b"z", c
netd("vm", "remove", "vm2")
assert old.recv(9) == b"" and "vm2" not in netd("vm", "list")
print("VZ: ok commands at run time")
EOS
fi
{ cat "$W/a.log" "$W/fwd.txt"; grep -v 'netd: stats' "$W/netd.log"; } | tr -d '\r' | tee "$W/out.txt"
echo "logs: $W"
if [ ! -e "$W/hangs" ] && grep -q DONE "$W/out.txt" && ! grep -qE 'FAIL|error' <(grep -v refused "$W/out.txt" | sed 's/"errors":0//'); then echo "VZ: PASS"; else echo "VZ: FAIL"; exit 1; fi
