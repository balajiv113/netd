#!/usr/bin/env python3
"""Compares networks for QEMU on Linux with KVM, in a few minutes.

  bench/vmtest/fetch.sh    # once, for the guest's kernel
  python3 bench/compare_linux.py [--rounds 2] [--secs 2] [--out FILE.json] [CONTENDER...]

The guest is that of bench/vmtest/netvm.sh, with 2 CPUs. Tests are those of
compare_mac.py. Rounds are interleaved, as the machines of a CI differ a lot:
only results of one run can be compared. tap-vhost needs sudo, those of passt
and gvproxy need $PASST and $GVPROXY.

For experiments, netd takes settings: netd:queues=1,vcpus=4,NETD_WRITERS=2,
--busy-poll-us=0,bin=/path/to/netd (passt: only pin, vmpin, hostpin and ring), and NETD_WITHOUT is a mask of virtio features
that guests are not offered. pin=3, vmpin=0+1 and hostpin=2 keep netd, the VM and
the host's programs on some CPUs, and ring=256 sets the entries of the rings; A and a are the two threads of the first core,
B and b those of the second. thp=advise has the host use huge pages for
shared memory, and append=idle=poll adds to the guest's command line;
cpu=-fsrm+-erms takes features from its processor (by default those that netd
recommends, for all contenders, and none with cpu=migratable=on). --tests up1 does only that one.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from compare_mac import BIN, ROOT, TESTS, Procs, first_line, median, native, results, servers, table, wait_for

E = os.environ
CACHE = Path(E.get("VMTEST_CACHE", Path.home() / ".cache" / "netd-vmtest")) / "x"
KERNEL = E.get("KERNEL", CACHE / "boot" / f"vmlinuz-{E.get('KVER', '6.8.0-147')}-generic")
MAC = "52:54:00:00:00:0a"
TAP = "ncmptap0"
THP = "/sys/kernel/mm/transparent_hugepage/shmem_enabled"
CPU_FLAGS = ""
NOTES = {
    "native": "host loopback, all CPUs",
    "native-2cpu": "host loopback on as many CPUs as the guest has",
    "tap-vhost": "the kernel's own vhost-net; needs root",
    "passt": "over a socket",
    "passt-vu": "vhost-user",
    "gvproxy": "its default MTU, 1500",
    "gvproxy-jumbo": "MTU 65520, set by hand",
    "slirp": "QEMU's default",
    "netd": "--vhost-user-net",
    "netd-stream": "--net-stream",
}


def possible(name):
    return ("passt" not in name or "PASST" in E) and ("gvproxy" not in name or "GVPROXY" in E)


def cpu():
    """Busy and all time of the host."""
    v = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return sum(v) - v[3] - v[4], sum(v)


def cpu_flags():
    """What netd recommends to add to -cpu host here; all networks profit."""
    w = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp"))
    p = subprocess.Popen([BIN / "netd", "--control", w / "c.sock"], stderr=subprocess.DEVNULL)
    try:
        wait_for((w / "c.sock").exists)
        r = subprocess.run([BIN / "netd", "call", "--control", w / "c.sock", '{"cmd":"info"}'], capture_output=True, text=True).stdout
        return json.loads(r)["ok"].get("cpu_flags", "")
    finally:
        p.terminate()
        p.wait()


def cores():
    """Names of CPUs by core: A and a are two threads of one."""
    first = {}
    for i in range(os.cpu_count()):
        first.setdefault(Path(f"/sys/devices/system/cpu/cpu{i}/topology/thread_siblings_list").read_text(), []).append(str(i))
    return {n: c for (x, y), t in zip(("Aa", "Bb", "Cc", "Dd"), first.values()) for n, c in zip((x, y), t)}


def profile(vm, log, out):
    """What the host's CPUs do during the transfers."""
    for after, test in ((None, "up1"), ("up1", "down1"), ("down1", "up4"), ("up4", "down4")):
        if test not in TESTS:
            continue
        while after in TESTS and f"cmp {after} " not in log.read_text(errors="replace"):
            if vm.poll() is not None:
                return
            time.sleep(0.05)
        # The guest has to boot first.
        time.sleep(1 if after in TESTS else 5)
        data = out.with_suffix(".data")
        subprocess.run(["sudo", "perf", "record", "-q", "-e", "cpu-clock", "-F", "1999", "-g", "-a", "-o", data, "--", "sleep", "1"], stderr=subprocess.DEVNULL)
        rep = ["sudo", "perf", "report", "-i", data, "--stdio", "-q", "--percent-limit", "0.4", "-g", "none", "--no-children", "--sort"]
        with open(out, "a") as f:
            for keys in ("comm", "comm,sym"):
                r = subprocess.run([*rep, keys], capture_output=True, text=True).stdout
                f.write(f"== {test} {keys}\n" + "\n".join(x for x in r.splitlines() if x.strip() and x[0] != "#") + "\n")
            # Of each of the two: its functions, and what they are called for.
            for who in ("netd-worker", "passt.avx2,passt.avx512,passt", "iperf3"):
                for limit, graph in (("0.3", ["-g", "none", "--no-children"]), ("2", ["-g", "none", "--children"])):
                    r = subprocess.run([*rep[:7], "--percent-limit", limit, "--percentage", "relative", "--comm", who, *graph, "--sort", "sym"],
                                       capture_output=True, text=True).stdout
                    f.write(f"== {test} {who} {graph[-1]}\n" + "\n".join(x for x in r.splitlines() if x.strip() and x[0] != "#") + "\n")


def measure(name, initrd, secs, crr=True, perf=None):
    kind, _, settings = name.partition(":")
    opts = dict(o.split("=", 1) for o in settings.split(",") if o)
    vcpus, queues = opts.pop("vcpus", "2"), int(opts.pop("queues", "2"))
    ring = opts.pop("ring", None if kind.startswith("passt") else "1024")
    cpu = f"host,{opts.pop('cpu').replace('+', ',')}" if "cpu" in opts else "host" + CPU_FLAGS
    thp, append = opts.pop("thp", None), opts.pop("append", "").replace("+", " ")
    w = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp"))
    procs = Procs()
    if thp:
        old = re.search(r"\[(\w+)\]", Path(THP).read_text())[1]
        subprocess.run(["sudo", "tee", THP], input=thp, text=True, stdout=subprocess.DEVNULL, check=True)
    pin = {k: ["taskset", "-c", ",".join(cores().get(c, c) for c in v.split("+"))] if (v := opts.pop(k, None)) else [] for k in ("pin", "vmpin", "hostpin")}
    pre = ["taskset", "-c", "0,1"] if kind == "native-2cpu" else pin["hostpin"]
    try:
        ip = "172.30.0.1" if kind == "tap-vhost" else "127.0.0.1"
        if kind == "tap-vhost":
            subprocess.run(f"sudo ip tuntap add dev {TAP} mode tap user $(id -un) && sudo ip addr add {ip}/24 dev {TAP} && "
                           f"sudo ip link set {TAP} up && sudo modprobe vhost_net && sudo chmod 666 /dev/vhost-net", shell=True, check=True)
        servers(procs, w, ip, pre)
        time.sleep(0.3)
        if kind.startswith("native"):
            return native(secs, pre)
        host, more, dev = "192.168.5.2", "", f"virtio-net-pci,netdev=n0,mac={MAC},romfile="
        if kind == "tap-vhost":
            net, host, more = ["-netdev", f"tap,id=n0,ifname={TAP},script=no,downscript=no,vhost=on"], ip, " addr=172.30.0.2"
        elif kind == "slirp":
            net, host = ["-netdev", "user,id=n0"], "10.0.2.2"
        elif kind.startswith("passt"):
            # The guest's router is the host.
            s, host = w / "p.sock", "router"
            procs.add([*pin["pin"], E["PASST"], "-f", "-q", *["--vhost-user"] * (kind == "passt-vu"), "--socket", s], w / "net.log")
            wait_for(s.exists)
            net = (["-chardev", f"socket,id=c0,path={s}", "-netdev", "vhost-user,id=n0,chardev=c0"] if kind == "passt-vu"
                   else ["-netdev", f"stream,id=n0,server=off,addr.type=unix,addr.path={s}"])
            dev += f",rx_queue_size={ring},tx_queue_size={ring}" if ring else ""
        elif kind.startswith("gvproxy"):
            s, host, mtu = w / "g.sock", "192.168.127.254", 65520 if kind == "gvproxy-jumbo" else 1500
            procs.add([E["GVPROXY"], "-mtu", mtu, "-ssh-port", "-1", "-listen", f"unix://{w}/api.sock", "-listen-qemu", f"unix://{s}"], w / "net.log")
            wait_for(s.exists)
            net, more = ["-netdev", f"stream,id=n0,server=off,addr.type=unix,addr.path={s}"], f" mtu={mtu}"
            dev += f",host_mtu={mtu}"
        else:
            s = w / "a.sock"
            args = [x for k, v in opts.items() if k.startswith("--") for x in (k, v)]
            env = {**E, **{k: v for k, v in opts.items() if k.isupper() or k.startswith("NETD_")}}
            procs.add([*pin["pin"], opts.get("bin", BIN / "netd"), "--net-stream" if kind == "netd-stream" else "--vhost-user-net", s, *args], w / "net.log", env=env)
            wait_for(s.exists)
            if kind == "netd-stream":
                net = ["-netdev", f"stream,id=n0,server=off,addr.type=unix,addr.path={s}"]
            else:
                net = ["-chardev", f"socket,id=c0,path={s}", "-netdev", f"vhost-user,id=n0,chardev=c0,queues={queues}"]
                dev += f",rx_queue_size={ring},tx_queue_size={ring}" + (f",mq=on,vectors={2 * queues + 2}" if queues > 1 else "")
        log = w / "guest.log"
        vm = procs.add([*pin["vmpin"], "qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-cpu", cpu, "-smp", vcpus, "-m", "1G",
                        "-object", "memory-backend-memfd,id=mem,size=1G,share=on", "-numa", "node,memdev=mem",
                        "-nodefaults", "-display", "none", "-serial", f"file:{log}", "-no-reboot", *net, "-device", dev,
                        "-kernel", KERNEL, "-initrd", initrd,
                        "-append", f"console=ttyS0 rdinit=/init quiet role=a secs={secs} compare={host}{more}{'' if crr and 'crr' in TESTS else ' nocrr'} tests={','.join(TESTS)} {append}"], w / "qemu.log")
        if perf:
            wait_for(log.exists)
            profile(vm, log, perf)
        if thp:
            time.sleep(4)
            print(f"{name}: {re.search(r'ShmemHugePages:.*', Path('/proc/meminfo').read_text())[0]}", file=sys.stderr)
        try:
            vm.wait(8 * secs + 130)
        except subprocess.TimeoutExpired:
            pass
        res = results(log)
        if any(res[t] is None for t in TESTS if crr or t != "crr"):
            print(f"{name}: incomplete\n" + "\n".join(f.read_text(errors="replace")[-600:] for f in w.glob("*.log")), file=sys.stderr)
        if "detail" in append:
            print("\n".join(f"{name} {x}" for x in log.read_text(errors="replace").splitlines() if " detail " in x), file=sys.stderr)
        if "NETD_STATS" in opts:
            print("\n".join(x for x in (w / "net.log").read_text().splitlines() if "stats" in x), file=sys.stderr)
        return res
    finally:
        procs.stop()
        if thp:
            subprocess.run(["sudo", "tee", THP], input=old, text=True, stdout=subprocess.DEVNULL, check=True)
        if kind == "tap-vhost":
            subprocess.run(["sudo", "ip", "link", "del", TAP])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ways", nargs="*", metavar="CONTENDER", help=", ".join(NOTES))
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--secs", type=int, default=2)
    ap.add_argument("--out")
    ap.add_argument("--tests", default=",".join(TESTS))
    ap.add_argument("--profile", help="prefix of files for profiles of the host, of one more round; needs perf")
    a = ap.parse_args()
    TESTS[:] = a.tests.split(",")
    global CPU_FLAGS
    CPU_FLAGS = cpu_flags()
    if CPU_FLAGS:
        print(f"guests run with -cpu host{CPU_FLAGS}", file=sys.stderr)
    a.ways = a.ways or [n for n in NOTES if possible(n)]
    initrd = Path(E.get("INITRD") or Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp")) / "initrd.gz")
    # Builds netd as well.
    if not E.get("INITRD"):
        subprocess.run([ROOT / "bench" / "vmtest" / "netvm.sh"], env={**E, "INITRD_OUT": str(initrd)}, check=True)
    runs = {n: [] for n in a.ways}
    for i in range(a.rounds):
        # Nobody always has the same predecessor.
        k = i % len(a.ways)
        for n in (a.ways[k:] + a.ways[:k])[:: 1 if i // len(a.ways) % 2 == 0 else -1]:
            b0, t0 = cpu()
            r = measure(n, initrd, a.secs, all(r.get("crr_secs", 0) < 10 for r in runs[n]))
            b1, t1 = cpu()
            runs[n].append(r)
            print(f"round {i + 1} {n}: {r} busy {(b1 - b0) / (t1 - t0):.0%}", file=sys.stderr, flush=True)
    for n in a.ways if a.profile else ():
        if not n.startswith("native"):
            measure(n, initrd, max(a.secs, 8), False, Path(a.profile + re.sub(r"[^\w.-]", "_", n) + ".txt"))
    med = median(runs)
    if a.out:
        model = re.search(r"model name\s*: (.*)", Path("/proc/cpuinfo").read_text())
        about = {"date": time.strftime("%Y-%m-%d"), "cpu": model and model[1], "cpus": os.cpu_count(), "kernel": os.uname().release,
                 "qemu": first_line(["qemu-system-x86_64", "--version"]), "netd": first_line(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"])}
        Path(a.out).write_text(json.dumps({"about": about, "median": med, "runs": runs}, indent=1) + "\n")
    table(med, {n: NOTES.get(n, "") for n in med})


if __name__ == "__main__":
    main()
