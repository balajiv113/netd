#!/bin/bash
# Boots two guests on `netd --vhost-user-net` (no agent, no root) and tests
# DHCP, DNS, UDP, TCP in both directions with integrity checks, port forwards,
# and guest-to-guest traffic. Works without KVM (slowly).
#   bench/vmtest/netvm.sh
# Needs: qemu-system-$(uname -m), iperf3, cpio, gzip, python3, and a readable
# KERNEL with built-in virtio-net plus a static BUSYBOX. By default those that
# vmtest.sh downloads (x86) are used.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
C=${VMTEST_CACHE:-$HOME/.cache/netd-vmtest}/x
KERNEL=${KERNEL:-$C/boot/vmlinuz-${KVER:-6.8.0-147}-generic}
BUSYBOX=${BUSYBOX:-$C/usr/bin/busybox}
SECS=${SECS:-3}
QUEUES=${QUEUES:-2} # queue pairs per guest
LINK=${LINK:-vhost} # or stream: frames over a socket, as on hosts without vhost-user
[ -r "$KERNEL" ] && [ -x "$BUSYBOX" ] || { echo "no KERNEL or BUSYBOX; run bench/vmtest/vmtest.sh first" >&2; exit 1; }
cargo build --release -q --manifest-path "$ROOT/Cargo.toml"
N=${CARGO_TARGET_DIR:-$ROOT/target}/release
W=$(mktemp -d)
R=$W/rootfs
mkdir -p "$R"/{bin,proc,sys,dev,tmp,etc}
cp "$BUSYBOX" "$R/bin/busybox"
for b in sh mount ip poweroff sleep cat echo grep tr timeout udhcpc nslookup nc ping wget md5sum cut seq head dd; do ln -s busybox "$R/bin/$b"; done
cp "$N/nbench" "$(command -v iperf3)" "$R/bin/"
{ ldd "$N/nbench"; ldd "$(command -v iperf3)"; } | grep -o '/[^ ]*' | sort -u |
  while read -r l; do mkdir -p "$R$(dirname "$l")"; cp -L "$l" "$R$l"; done
cat > "$R/dhcp.sh" <<'EOS'
#!/bin/sh
[ "$1" = bound ] || exit 0
ip addr add "$ip/24" dev "$interface"; ip link set "$interface" mtu "$mtu"
ip route add default via "$router"; echo "nameserver $dns" > /etc/resolv.conf
echo "NETVM: $role lease $ip mtu $mtu dns $dns router $router"
EOS
cat > "$R/init" <<'EOS'
#!/bin/sh
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
export role=$(grep -o 'role=[^ ]*' /proc/cmdline | cut -d= -f2)
export S=$(grep -o 'secs=[^ ]*' /proc/cmdline | cut -d= -f2)
say() { echo "NETVM: $role $*"; }
ip link set lo up; ip link set eth0 up
udhcpc -i eth0 -q -n -t 5 -T 1 -O mtu -s /dhcp.sh >/tmp/dhcp.log 2>&1 || { say "FAIL dhcp"; cat /tmp/dhcp.log; ip addr; cat /proc/net/dev; poweroff -f; }
grep NETVM /tmp/dhcp.log
if [ "$role" = b ]; then
  iperf3 -s >/dev/null 2>&1 &
  nbench server 0.0.0.0:7000 &
  while :; do say ready; sleep 1; ping -c1 -W1 192.168.5.2 >/dev/null; done
fi
G=192.168.5.2; B=192.168.5.16
ping -c1 -W5 $G >/dev/null && say "ok ping gateway" || say "FAIL ping gateway"
nslookup test.netd 2>/dev/null | grep -q 10.9.8.7 && say "ok dns" || say "FAIL dns"
sum=$(wget -q -O - http://$G:7080/blob | md5sum | cut -d' ' -f1)
grep -q "blob=$sum" /proc/cmdline && say "ok download integrity" || say "FAIL download integrity $sum"
wget -q -O - http://$G:7080/small | grep -q small-file && say "ok eof" || say "FAIL eof"
dd if=/dev/zero bs=65536 count=300 2>/dev/null | tr '\0' x | nc $G 7081 | grep -q "19660800 1" && say "ok upload integrity" || say "FAIL upload integrity"
say "refused $(nbench crr $G:1 1 2>&1)"
perf() { # name target iperf-args
  local n=$1 t=$2; shift 2
  say "perf $n $(iperf3 -c $t -t $S -O 1 --connect-timeout 5000 "$@" 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')"
}
perf up1 $G; perf down1 $G -R; perf up4 $G -P 4; perf down4 $G -P 4 -R
perf udp $G -u -b 200M -l 1400
say "rr $(nbench rr $G:7000 2000 2>&1)"
say "crr $(nbench crr $G:7000 2 2>&1)"
i=0; until ping -c1 -W1 $B >/dev/null; do i=$((i+1)); [ $i -lt 90 ] || { say "FAIL ping guest b"; break; }; done
perf g2g-up1 $B; perf g2g-down1 $B -R; perf g2g-up4 $B -P 4; perf g2g-bidir $B --bidir
say "g2g-rr $(nbench rr $B:7000 2000 2>&1)"
say "g2g-crr $(nbench crr $B:7000 2 2>&1)"
iperf3 -s -1 -p 5301 >/dev/null 2>&1 & fwd=$!
# Port 5301 in state LISTEN.
until cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -q ':14B5 .* 0A '; do sleep 0.1; done
say fwd-ready
wait $fwd
say DONE; poweroff -f
EOS
chmod +x "$R/init" "$R/dhcp.sh"
(cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > "$W/initrd.gz")

mkdir "$W/www"; echo small-file > "$W/www/small"
head -c 20000000 /dev/urandom > "$W/www/blob"; SUM=$(md5sum "$W/www/blob" | cut -d' ' -f1)
cat > "$W/host.py" <<'EOS'
import http.server, os, socket, sys, threading
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    # No Content-Length: only the connection's end tells the client it is over.
    def do_GET(self):
        self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\n" + open(self.path[1:], "rb").read())
def upload():
    l = socket.create_server(("127.0.0.1", 7081))
    while True:
        c, n, ok = l.accept()[0], 0, 1
        while d := c.recv(1 << 20):
            n += len(d); ok &= d.count(b"x") == len(d)
        c.sendall(b"%d %d\n" % (n, ok)); c.close()
def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 7053))
    while True:
        q, a = s.recvfrom(512); end = q.index(0, 12) + 5
        if q[end - 3] == 1: s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end] + b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4\x0a\x09\x08\x07", a)
        else: s.sendto(q[:2] + b"\x81\x80\0\1\0\0\0\0\0\0" + q[12:end], a)
for f in (upload, dns): threading.Thread(target=f, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 7080), H).serve_forever()
EOS
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
python3 "$W/host.py" "$W/www" >"$W/host.log" 2>&1 & PIDS+=($!)
iperf3 -s -p 5201 >"$W/iperf.log" 2>&1 & PIDS+=($!)
"$N/nbench" server 127.0.0.1:7000 >"$W/nb.log" 2>&1 & PIDS+=($!)
OPT=--vhost-user-net; [ "$LINK" = vhost ] || OPT=--net-stream
NETD_STATS=1 "$N/netd" "$OPT" "$W/a.sock" "$OPT" "$W/b.sock" --dns 127.0.0.1:7053 \
  --forward 127.0.0.1:15301=5301 --forward 127.0.0.1:15302=192.168.5.16:5201 >"$W/netd.log" 2>&1 & PIDS+=($!); NETD=$!
for _ in $(seq 50); do [ -S "$W/a.sock" ] && [ -S "$W/b.sock" ] && break; sleep 0.1; done
ARCH=$(uname -m); ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
case $ARCH in
  aarch64) M=(-machine virt -cpu "$([ $ACCEL = kvm ] && echo host || echo cortex-a72)"); CON=ttyAMA0 ;;
  *) M=(-machine q35); CON=ttyS0 ;;
esac
guest() { # role mac
  if [ "$LINK" = vhost ]; then
    NET=(-object memory-backend-memfd,id=mem,size=512M,share=on -numa node,memdev=mem
      -chardev "socket,id=c0,path=$W/$1.sock" -netdev "vhost-user,id=n0,chardev=c0,queues=$QUEUES"
      -device "virtio-net-pci,netdev=n0,mac=$2,rx_queue_size=1024,tx_queue_size=1024,mq=on,vectors=$((2 * QUEUES + 2)),romfile=")
  else
    NET=(-netdev "stream,id=n0,addr.type=unix,addr.path=$W/$1.sock" -device "virtio-net-pci,netdev=n0,mac=$2,romfile=")
  fi
  exec timeout "${TIMEOUT:-240}" "qemu-system-$ARCH" "${M[@]}" -accel $ACCEL -smp 2 -m 512 -nodefaults -display none \
    "${NET[@]}" \
    -kernel "$KERNEL" -initrd "$W/initrd.gz" -append "console=$CON rdinit=/init quiet role=$1 secs=$SECS blob=$SUM" \
    -serial "file:$W/$1.log" -no-reboot
}
guest b 52:54:00:00:00:0b 2>"$W/qemu-b.log" & PIDS+=($!)
guest a 52:54:00:00:00:0a 2>"$W/qemu-a.log" & PIDS+=($!); Q=$!
for i in $(seq 1000); do [ "$i" != 100 ] || [ -s "$W/a.log" ] || { echo "guest does not boot"; kill $Q; break; }; grep -q fwd-ready "$W/a.log" 2>/dev/null && break; grep -q HandleRequest "$W/netd.log" && { kill $Q; break; }; kill -0 $Q 2>/dev/null || break; sleep 0.2; done
if grep -q fwd-ready "$W/a.log"; then
  for f in fwd-a:15301 fwd-b:15302; do
    echo "NETVM: host perf ${f%:*} $(iperf3 -c 127.0.0.1 -p "${f#*:}" -t "$SECS" -O 1 --connect-timeout 5000 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')"
  done > "$W/fwd.txt"
  echo "NETVM: host netd open fds $(ls "/proc/$NETD/fd" | wc -l)" >> "$W/fwd.txt"
fi
wait $Q || true
{ grep -h -a 'NETVM: b lease' "$W/b.log"; grep -a NETVM "$W/a.log"; cat "$W/fwd.txt" 2>/dev/null; grep -v 'netd: stats' "$W/netd.log"; } | tr -d '\r' | tee "$W/out.txt" || true
cat "$W"/qemu-?.log
echo "logs: $W"
if grep -q DONE "$W/out.txt" && ! grep -qE 'FAIL|error -|"errors":[1-9].*"conns":[1-9]' "$W/out.txt" &&
  [ "$(grep -c 'perf .* [1-9][0-9.]* [MG]bits/sec' "$W/out.txt")" -eq 11 ] &&
  [ "$(grep -c '"errors":0' "$W/out.txt")" -eq 2 ] && grep -q 'refused {"conns":0,"errors":[1-9]' "$W/out.txt"; then
  echo "NETVM: PASS"
else
  grep 'netd: stats' "$W/netd.log" | tail -4
  echo "NETVM: FAIL"; exit 1
fi
