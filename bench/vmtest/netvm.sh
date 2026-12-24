#!/bin/bash
# Boots two guests on `netd --vhost-user-net` (no root) and tests
# DHCP, DNS, UDP, TCP in both directions with integrity checks, IPv6, pings,
# port forwards, and guest-to-guest traffic. Works without KVM (slowly).
#   bench/vmtest/netvm.sh
# Needs: qemu-system-$(uname -m), iperf3, cpio, gzip, python3, and a readable
# KERNEL with built-in virtio-net plus a static BUSYBOX. By default those that
# fetch.sh downloads (x86) are used.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
C=${VMTEST_CACHE:-$HOME/.cache/netd-vmtest}/x
KERNEL=${KERNEL:-$C/boot/vmlinuz-${KVER:-6.8.0-147}-generic}
BUSYBOX=${BUSYBOX:-$C/usr/bin/busybox}
SECS=${SECS:-3}
QUEUES=${QUEUES:-2} # queue pairs per guest
LINK=${LINK:-vhost} # or stream: frames over a socket, as on hosts without vhost-user
[ -r "$KERNEL" ] && [ -x "$BUSYBOX" ] || { echo "no KERNEL or BUSYBOX; run bench/vmtest/fetch.sh first" >&2; exit 1; }
[ -n "${NO_BUILD:-}" ] || cargo build --release -q --manifest-path "$ROOT/Cargo.toml"
N=${CARGO_TARGET_DIR:-$ROOT/target}/release
ulimit -n "$(ulimit -Hn)"
W=$(mktemp -d)
R=$W/rootfs
mkdir -p "$R"/{bin,proc,sys,dev,tmp,etc}
cp "$BUSYBOX" "$R/bin/busybox"
for b in sh mount ip poweroff sleep cat echo grep tr timeout udhcpc udhcpc6 nslookup nc ping wget md5sum cut seq head dd; do ln -s busybox "$R/bin/$b"; done
cp "$N/nbench" "$(command -v iperf3)" "$R/bin/"
{ ldd "$N/nbench"; ldd "$(command -v iperf3)"; } | grep -o '/[^ ]*' | sort -u |
  while read -r l; do mkdir -p "$R$(dirname "$l")"; cp -L "$l" "$R$l"; done
cat > "$R/dhcp.sh" <<'EOS'
#!/bin/sh
[ "$1" = bound ] || exit 0
M=$(grep -o 'mtu=[^ ]*' /proc/cmdline | cut -d= -f2); mtu=${M:-${mtu:-1500}}
ip addr add "$ip/24" dev "$interface"; ip link set "$interface" mtu "$mtu"
ip route add default via "$router" dev "$interface" onlink; echo "nameserver $dns" > /etc/resolv.conf
echo "NETVM: $role lease $ip mtu $mtu dns $dns router $router"
EOS
cat > "$R/dhcp6.sh" <<'EOS'
#!/bin/sh
[ "$1" = bound ] || exit 0
ip -6 addr add "$ipv6/128" dev "$interface"
EOS
cat > "$R/init" <<'EOS'
#!/bin/sh
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
export role=$(grep -o 'role=[^ ]*' /proc/cmdline | cut -d= -f2)
export S=$(grep -o 'secs=[^ ]*' /proc/cmdline | cut -d= -f2)
say() { echo "NETVM: $role $*"; }
ip link set lo up; ip link set eth0 up; ulimit -n 65536
A=$(grep -o 'addr=[^ ]*' /proc/cmdline | cut -d= -f2)
if [ -n "$A" ]; then ip addr add $A/24 dev eth0; else udhcpc -i eth0 -q -n -t 5 -T 1 -O mtu -s /dhcp.sh >/tmp/dhcp.log 2>&1 || { say "FAIL dhcp"; cat /tmp/dhcp.log; ip addr; cat /proc/net/dev; poweroff -f; }; fi
grep NETVM /tmp/dhcp.log
grep -qE 'compare=|rounds=|stress=' /proc/cmdline || {
  # It asks from the link's own address, which the kernel has to find free first.
  i=0; until ip -6 addr show dev eth0 | grep fe80 | grep -qv tentative; do i=$((i+1)); [ $i -lt 100 ] || break; sleep 0.1; done
  udhcpc6 -i eth0 -q -n -t 5 -T 1 -s /dhcp6.sh >/tmp/dhcp6.log 2>&1
  ip -6 addr | grep -q "fd6e:6574:6400::1[56]/128" && say "ok ipv6 lease" || { say "FAIL ipv6 lease"; cat /tmp/dhcp6.log; ip -6 addr; }
}
if [ "$role" = b ]; then
  iperf3 -s >/dev/null 2>&1 &
  nbench server [::]:7000 &
  while :; do say ready; sleep 1; ping -c1 -W1 192.168.5.2 >/dev/null; done
fi
G=192.168.5.2; B=192.168.5.16
if grep -q compare= /proc/cmdline; then
  # For compare_mac.py: speeds only, to the host's address as another network has it.
  G=$(grep -o 'compare=[^ ]*' /proc/cmdline | cut -d= -f2)
  [ $G != router ] || G=$(ip route | grep '^default' | cut -d' ' -f3)
  i=0; until timeout 2 nbench rr $G:7000 1 >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 20 ] || { say "FAIL no host at $G"; poweroff -f; }; sleep 0.5; done
  T=$(grep -o 'tests=[^ ]*' /proc/cmdline | cut -d= -f2 | tr , ' '); T=" ${T:-up1 down1 up4 down4 rr crr} "
  for t in up1 down1 up4 down4; do
    case $T in *" $t "*) ;; *) continue ;; esac
    R=; [ ${t%?} = up ] || R=-R
    if grep -q ' detail' /proc/cmdline; then
      # How the speed changes, and what the guest's CPUs do meanwhile.
      now() { grep '^cpu[0-9]' /proc/stat | cut -d' ' -f1-9; grep -E 'CPU0|virtio' /proc/interrupts | tr -s ' '; grep -E 'NET|SCHED' /proc/softirqs | tr -s ' '; grep '^ctxt' /proc/stat; }
      iperf3 -c $G -t 6 -i 0.5 --connect-timeout 5000 -P ${t#${t%?}} $R -f m >/tmp/i & sleep 3; now >/tmp/0
      # With profile=2 nokaslr: which functions the ticks of these two seconds hit.
      [ ! -e /proc/profile ] || echo >/proc/profile
      sleep 2; now >/tmp/1; cat /proc/profile >/tmp/p 2>/dev/null; wait $!
      [ ! -s /tmp/p ] || { grep -i ' [tw] ' /proc/kallsyms | grep -v '\[' | sort >/tmp/k; od -An -v -tu4 -w4 /tmp/p >/tmp/q; awk '
        function hex(h, i, v) { v = 0; for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
        FILENAME == "/tmp/k" { a = hex(substr($1, 8)); if ($3 == "_stext") base = a; at[n] = a; name[n++] = $3; next }
        FNR == 1 { step = $1; next }
        $1 > 0 { a = base + (FNR - 2) * step; while (k + 1 < n && at[k + 1] <= a) k++; hits[name[k]] += $1; all += $1 }
        END { for (f in hits) printf "%d %.1f%% %s\n", hits[f], 100 * hits[f] / all, f }' /tmp/k /tmp/q | sort -rn | head -30 >/tmp/2; }
      while read -r l; do say "detail $l"; done </tmp/i
      for f in 0 1 2; do [ ! -e /tmp/$f ] || while read -r l; do say "detail at $f $l"; done </tmp/$f; done
    fi
    for i in 1 2 3; do
      r=$(iperf3 -c $G -t $S -O 1 --connect-timeout 5000 -P ${t#${t%?}} $R -f m 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')
      case $r in *receiver*) break ;; esac; sleep 1
    done
    say "cmp $t $r (try $i)"
  done
  I=$(grep -o 'idle=[^ ]*' /proc/cmdline | cut -d= -f2)
  if [ -n "$I" ]; then
    # Connections that nothing happens on, as those of a shell.
    for i in $(seq 20); do sleep $I | nc $G 7000 >/dev/null & done
    say idle; sleep $I
  fi
  case $T in *" rr "*) ;; *) say DONE; poweroff -f ;; esac
  say "cmp rr $(nbench rr $G:7000 5000 2>&1)"
  grep -q nocrr /proc/cmdline || say "cmp crr $(nbench crr $G:7000 2 2>&1)"
  say DONE; sleep 1; poweroff -f
fi
if grep -q stress= /proc/cmdline; then
  # Many short transfers, until a download stalls.
  for i in $(seq $(grep -o 'stress=[^ ]*' /proc/cmdline | cut -d= -f2)); do
    u=$(iperf3 -c $G -t 2 -O 1 --connect-timeout 5000 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')
    r=$(iperf3 -c $G -t 2 -O 1 -R --connect-timeout 5000 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')
    say "perf stress-$i up $u down $r"
    case $r in *Gbits*) ;; *) say "FAIL stress-$i"; break ;; esac
  done
  poweroff -f
fi
if grep -q rounds= /proc/cmdline; then
  # Speeds only.
  for i in $(seq $(grep -o 'rounds=[^ ]*' /proc/cmdline | cut -d= -f2)); do
    for t in up1 down1 up4 down4; do
      say "start $t"; say "perf $t $(nbench ${t%?} $G:7000 $S ${t#${t%?}} 2>&1)"
    done
  done
  poweroff -f
fi
ping -c1 -W5 $G >/dev/null && say "ok ping gateway" || say "FAIL ping gateway"
nslookup test.netd 2>/dev/null | grep -q 10.9.8.7 && say "ok dns" || say "FAIL dns"
sum=$(wget -q -O - http://$G:7080/blob | md5sum | cut -d' ' -f1)
grep -q "blob=$sum" /proc/cmdline && say "ok download integrity" || say "FAIL download integrity $sum"
wget -q -O - http://$G:7080/small | grep -q small-file && say "ok eof" || say "FAIL eof"
dd if=/dev/zero bs=65536 count=300 2>/dev/null | tr '\0' x | nc $G 7081 | grep -q "19660800 1" && say "ok upload integrity" || say "FAIL upload integrity"
G6=fd6e:6574:6400::2; B6=fd6e:6574:6400::16
i=0; until ping -c1 -W1 $G6 >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 10 ] || { say "FAIL ping gateway over IPv6"; ip -6 addr; ip -6 route; break; }; sleep 0.5; done
ip -6 route | grep -q '^default via fe80::2' && say "ok ipv6 route" || say "FAIL ipv6 route"
nslookup -type=aaaa test.netd fd6e:6574:6400::3 2>/dev/null | grep -q fd99::7 && say "ok ipv6 dns" || say "FAIL ipv6 dns"
sum=$(wget -q -O - http://[$G6]:7080/blob | md5sum | cut -d' ' -f1)
grep -q "blob=$sum" /proc/cmdline && say "ok ipv6 download integrity" || say "FAIL ipv6 download integrity $sum"
O=$(grep -o 'ping=[^ ]*' /proc/cmdline | cut -d= -f2)
[ -z "$O" ] || { ping -c2 -W5 $O | grep -q ' 0% packet loss' && say "ok ping beyond" || say "FAIL ping beyond $O"; }
say "refused $(nbench crr $G:1 1 2>&1)"
perf() { # name target iperf-args
  local n=$1 t=$2; shift 2
  if [ $t = $G ] && grep -q tool=nbench /proc/cmdline; then
    # The host has no iperf3.
    local dir=up c=1; [ "$1" = -P ] && { c=$2; shift 2; }; [ "$1" = -R ] && dir=down; [ "$1" = -u ] && return
    say "perf $n $(nbench $dir $t:7000 $S $c 2>&1)"; return
  fi
  # On a slow computer the server may still be at the last test.
  local r i; for i in 1 2 3 4 5; do
    r=$(iperf3 -c $t -t $S -O 1 --connect-timeout 5000 "$@" 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')
    case $r in *busy*) sleep 1 ;; *) break ;; esac
  done
  say "perf $n $r"
}
perf up1 $G; perf down1 $G -R; perf up4 $G -P 4; perf down4 $G -P 4 -R
perf udp $G -u -b 200M -l 1400
say "ipv6 up1 $(nbench up [$G6]:7000 $S 1 2>&1)"; say "ipv6 down1 $(nbench down [$G6]:7000 $S 1 2>&1)"
say "rr $(nbench rr $G:7000 2000 2>&1)"
say "crr $(nbench crr $G:7000 2 2>&1)"
i=0; until ping -c1 -W1 $B >/dev/null; do i=$((i+1)); [ $i -lt 90 ] || { say "FAIL ping guest b"; break; }; done
perf g2g-up1 $B; perf g2g-down1 $B -R; perf g2g-up4 $B -P 4; perf g2g-bidir $B --bidir
for b in $B6 fd6e:6574:6400:0:5054:ff:fe00:b; do ping -c1 -W5 $b >/dev/null && say "ok ping guest b at $b" || say "FAIL ping guest b at $b"; done
say "ipv6 g2g-up1 $(nbench up [$B6]:7000 $S 1 2>&1)"
say "g2g-rr $(nbench rr $B:7000 2000 2>&1)"
say "g2g-crr $(nbench crr $B:7000 2 2>&1)"
# Contents, over all ways there are. With the usual MTU, datagrams and pings travel in pieces.
check() { local n=$1 r; shift; r=$("$@" 2>&1) && say "ok $n $r" || say "FAIL $n $r"; }
X=$(grep -o 'beyond=[^ ]*' /proc/cmdline | cut -d= -f2 | tr , ' ')
for t in $G:7000 [$G6]:7000 $B:7000 [$B6]:7000 $X; do check "contents $t" nbench verify $t 24 4; done
for mtu in 65520 1500; do
  ip link set eth0 mtu $mtu; ip route replace default via 192.168.5.2 dev eth0 onlink
  for t in $G:7000 [$G6]:7000 $B:7000 [$B6]:7000 $X; do check "udp mtu $mtu $t" nbench udp $t 1 1400 1472 1473 2000 9000 20000 65507; done
  for t in $G $G6 $B $B6 $O; do check "ping mtu $mtu $t" sh -c "ping -c3 -W2 -s 3000 $t | grep -o '[1-3] packets received'"; done
done
check "contents mtu 1500" nbench verify $G:7000 24 4
check "contents mtu 1500 $B" nbench verify $B:7000 24 4
check "connections $G" nbench many $G:7000 1000
check "connections $B" nbench many $B:7000 1000
grep -q tool=nbench /proc/cmdline && { say DONE; sleep 1; poweroff -f; }
iperf3 -s -1 -p 5301 >/dev/null 2>&1 & fwd=$!
# Port 5301 in state LISTEN.
until cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -q ':14B5 .* 0A '; do sleep 0.1; done
say fwd-ready
wait $fwd
say DONE; sleep 1; poweroff -f
EOS
chmod +x "$R/init" "$R/dhcp.sh" "$R/dhcp6.sh"
(cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > "$W/initrd.gz")
# For vz.sh, which runs where this guest cannot be put together.
[ -z "${INITRD_OUT:-}" ] || { cp "$W/initrd.gz" "$INITRD_OUT"; rm -r "$W"; exit; }

mkdir "$W/www"; echo small-file > "$W/www/small"
head -c 20000000 /dev/urandom > "$W/www/blob"; SUM=$(md5sum "$W/www/blob" | cut -d' ' -f1)
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT
python3 -B "$ROOT/bench/vmtest/host.py" "$W/www" >"$W/host.log" 2>&1 & PIDS+=($!)
iperf3 -s -p 5201 >"$W/iperf.log" 2>&1 & PIDS+=($!)
"$N/nbench" server 127.0.0.1:7000 >"$W/nb.log" 2>&1 & PIDS+=($!)
"$N/nbench" server [::1]:7000 >"$W/nb6.log" 2>&1 & PIDS+=($!)
# Addresses beyond the gateway, which the caller has given to this host.
for b in ${BEYOND:-}; do "$N/nbench" server "$b" >>"$W/nbx.log" 2>&1 & PIDS+=($!); done
# Another address of the host than the loopback, if pings are allowed.
PING=$(ip route get 192.0.2.1 2>/dev/null | grep -o 'src [0-9.]*' | cut -d' ' -f2 || true)
python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 1)' 2>/dev/null || PING=
OPT=--vhost-user-net; [ "$LINK" = vhost ] || OPT=--net-stream
NETD_STATS=$([ -n "${STRESS:-}" ] && echo 2 || echo 1) "$N/netd" "$OPT" "$W/a.sock" "$OPT" "$W/b.sock" --dns 127.0.0.1:7053 \
  --forward 127.0.0.1:15301=5301 --forward 127.0.0.1:15302=192.168.5.16:5201 \
  --forward 127.0.0.1:15303/udp=192.168.5.16:7000 \
  --forward [::1]:15304=[fd6e:6574:6400::16]:7000 --forward 127.0.0.1:15305/udp=[fd6e:6574:6400::16]:7000 >"$W/netd.log" 2>&1 & PIDS+=($!); NETD=$!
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
    -kernel "$KERNEL" -initrd "$W/initrd.gz" -append "console=$CON rdinit=/init quiet role=$1 secs=$SECS blob=$SUM${PING:+ ping=$PING}${BEYOND:+ beyond=${BEYOND// /,}}${STRESS:+ stress=$STRESS}" \
    -serial "file:$W/$1.log" -no-reboot
}
guest b 52:54:00:00:00:0b 2>"$W/qemu-b.log" & PIDS+=($!)
guest a 52:54:00:00:00:0a 2>"$W/qemu-a.log" & PIDS+=($!); Q=$!
for i in $(seq 1000); do [ "$i" != 100 ] || [ -s "$W/a.log" ] || { echo "guest does not boot"; kill $Q; break; }; grep -q fwd-ready "$W/a.log" 2>/dev/null && break; grep -q HandleRequest "$W/netd.log" && { kill $Q; break; }; kill -0 $Q 2>/dev/null || break; sleep 0.2; done
if grep -q fwd-ready "$W/a.log"; then
  for f in fwd-a:15301 fwd-b:15302; do
    echo "NETVM: host perf ${f%:*} $(iperf3 -c 127.0.0.1 -p "${f#*:}" -t "$SECS" -O 1 --connect-timeout 5000 2>&1 | grep -E 'receiver|error' | tail -1 | tr -s ' ')"
  done > "$W/fwd.txt"
  for p in 15303 15305; do python3 "$ROOT/bench/vmtest/udp.py" $p | sed "s/^/NETVM: host $p /" >> "$W/fwd.txt"; done
  echo "NETVM: host ipv6 forward $("$N/nbench" up [::1]:15304 "$SECS" 2>&1)" >> "$W/fwd.txt"
  echo "NETVM: host netd open fds $(ls "/proc/$NETD/fd" | wc -l)" >> "$W/fwd.txt"
fi
wait $Q || true
if [ -n "${STRESS:-}" ]; then
  grep -a NETVM "$W/a.log" | tr -d '\r'
  ! grep -aq FAIL "$W/a.log" || { grep -E '192.168.5.15|netd: queue' "$W/netd.log" | tail -30 | cut -c1-900; exit 1; }
  grep -E 'stats 192.168.5.15/|netd: conn .192.168.5.15' "$W/netd.log" | tail -12
  exit
fi
{ grep -h -a 'NETVM: b lease' "$W/b.log"; grep -a NETVM "$W/a.log"; cat "$W/fwd.txt" 2>/dev/null; grep -v 'netd: stats' "$W/netd.log"; } | tr -d '\r' | tee "$W/out.txt" || true
cat "$W"/qemu-?.log
echo "logs: $W"
if grep -q DONE "$W/out.txt" && ! grep -qE 'FAIL|error -|"errors":[1-9].*"conns":[1-9]' "$W/out.txt" &&
  [ "$(grep -c 'perf .* [1-9][0-9.]* [MG]bits/sec' "$W/out.txt")" -eq 11 ] &&
  [ "$(grep -c '"errors":0' "$W/out.txt")" -eq 2 ] && [ "$(grep -c 'ok udp forward' "$W/out.txt")" -eq 2 ] && [ "$(grep -c 'ipv6 .*gbps' "$W/out.txt")" -eq 4 ] && grep -q 'refused {"conns":0,"errors":[1-9]' "$W/out.txt"; then
  echo "NETVM: PASS"
else
  grep 'netd: stats' "$W/netd.log" | tail -4
  echo "NETVM: FAIL"; exit 1
fi
