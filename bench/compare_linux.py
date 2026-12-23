#!/usr/bin/env python3
"""Compares networks for QEMU on Linux with KVM, in a few minutes.

  bench/vmtest/vmtest.sh   # once, for the guest's kernel
  python3 bench/compare_linux.py [--rounds 2] [--secs 2] [--out FILE.json] [CONTENDER...]

The guest is that of bench/vmtest/netvm.sh, with 2 CPUs. Tests are those of
compare_mac.py. Rounds are interleaved, as the machines of a CI differ a lot:
only results of one run can be compared. tap-vhost needs sudo.

For experiments, netd takes settings: netd:queues=1,vcpus=4,NETD_WRITERS=2,
--busy-poll-us=0,bin=/path/to/netd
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
NOTES = {
    "native": "host loopback, all CPUs",
    "native-2cpu": "host loopback on as many CPUs as the guest has",
    "tap-vhost": "the kernel's own vhost-net; needs root",
    "slirp": "QEMU's default",
    "netd": "--vhost-user-net",
}


def cpu():
    """Busy and all time of the host."""
    v = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return sum(v) - v[3] - v[4], sum(v)


def measure(name, initrd, secs):
    kind, _, settings = name.partition(":")
    opts = dict(o.split("=", 1) for o in settings.split(",") if o)
    vcpus, queues = opts.pop("vcpus", "2"), int(opts.pop("queues", "2"))
    w = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp"))
    procs = Procs()
    pre = ["taskset", "-c", "0,1"] if kind == "native-2cpu" else []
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
        else:
            s = w / "a.sock"
            args = [x for k, v in opts.items() if k.startswith("--") for x in (k, v)]
            env = {**E, **{k: v for k, v in opts.items() if k.isupper() or k.startswith("NETD_")}}
            procs.add([opts.get("bin", BIN / "netd"), "--vhost-user-net", s, *args], w / "net.log", env=env)
            wait_for(s.exists)
            net = ["-chardev", f"socket,id=c0,path={s}", "-netdev", f"vhost-user,id=n0,chardev=c0,queues={queues}"]
            dev += ",rx_queue_size=1024,tx_queue_size=1024" + (f",mq=on,vectors={2 * queues + 2}" if queues > 1 else "")
        log = w / "guest.log"
        vm = procs.add(["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-cpu", "host", "-smp", vcpus, "-m", "1G",
                        "-object", "memory-backend-memfd,id=mem,size=1G,share=on", "-numa", "node,memdev=mem",
                        "-nodefaults", "-display", "none", "-serial", f"file:{log}", "-no-reboot", *net, "-device", dev,
                        "-kernel", KERNEL, "-initrd", initrd,
                        "-append", f"console=ttyS0 rdinit=/init quiet role=a secs={secs} compare={host}{more}"], w / "qemu.log")
        try:
            vm.wait(8 * secs + 60)
        except subprocess.TimeoutExpired:
            pass
        res = results(log)
        if any(res[t] is None for t in TESTS):
            print(f"{name}: incomplete\n" + "\n".join(f.read_text(errors="replace")[-600:] for f in w.glob("*.log")), file=sys.stderr)
        return res
    finally:
        procs.stop()
        if kind == "tap-vhost":
            subprocess.run(["sudo", "ip", "link", "del", TAP])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ways", nargs="*", default=list(NOTES), metavar="CONTENDER", help=", ".join(NOTES))
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--secs", type=int, default=2)
    ap.add_argument("--out")
    a = ap.parse_args()
    initrd = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp")) / "initrd.gz"
    # Builds netd as well.
    subprocess.run([ROOT / "bench" / "vmtest" / "netvm.sh"], env={**E, "INITRD_OUT": str(initrd)}, check=True)
    runs = {n: [] for n in a.ways}
    for i in range(a.rounds):
        for n in a.ways:
            b0, t0 = cpu()
            r = measure(n, initrd, a.secs)
            b1, t1 = cpu()
            runs[n].append(r)
            print(f"round {i + 1} {n}: {r} busy {(b1 - b0) / (t1 - t0):.0%}", file=sys.stderr, flush=True)
    med = median(runs)
    if a.out:
        model = re.search(r"model name\s*: (.*)", Path("/proc/cpuinfo").read_text())
        about = {"date": time.strftime("%Y-%m-%d"), "cpu": model and model[1], "cpus": os.cpu_count(), "kernel": os.uname().release,
                 "qemu": first_line(["qemu-system-x86_64", "--version"]), "netd": first_line(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"])}
        Path(a.out).write_text(json.dumps({"about": about, "median": med, "runs": runs}, indent=1) + "\n")
    table(med, {n: NOTES.get(n, "") for n in med})


if __name__ == "__main__":
    main()
