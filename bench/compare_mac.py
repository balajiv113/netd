#!/usr/bin/env python3
"""Compares user-mode networks for VMs on a Mac.

  KERNEL=Image INITRD=initrd.gz GVPROXY=gvproxy-darwin IPERF3=iperf3 \\
    python3 bench/compare_mac.py [--rounds 3] [--secs 2] [--out FILE.json] [CONTENDER...]

KERNEL and INITRD are those of bench/vmtest/vz.sh. Those that need another
macOS or a program that is not there are left out if none are named. All contenders boot the same
guest (2 vCPUs, 1 GiB) and reach servers on the host: iperf3 with one and four
streams each way, and nbench for the latency of 64-byte requests (rr) and for
connections per second (crr). Rounds are interleaved; the median is reported.
crr runs once if it stalls: gvproxy then keeps the guest waiting for a minute.
Nothing needs root, which leaves out QEMU's vmnet.
With --cpu it measures the processor time that transfers take instead, and what
is used while the VM is idle with 20 open connections. That of the whole
computer is what tells contenders apart: some work in the kernel or in the
hypervisor. Leave the computer alone meanwhile.
"""

import argparse
import ctypes
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release"
E = os.environ
ARM = os.uname().machine == "arm64"
QEMU = E.get("QEMU", "qemu-system-aarch64" if ARM else "qemu-system-x86_64")
IPERF3 = E.get("IPERF3", "iperf3")
MAC = "52:54:00:00:00:0a"
TESTS = ["up1", "down1", "up4", "down4", "rr", "crr"]

# Custom devices came with macOS 27.
CARDS = platform.system() == "Darwin" and int(platform.mac_ver()[0].split(".")[0]) >= 27

# name: hypervisor, network, address of the host in the guest, MTU, note
WAYS = {
    "native": (None, None, "127.0.0.1", None, "host loopback"),
    "vz-nat": ("vz", "nat", "router", 1500, "Apple's own NAT, in the kernel"),
    "vz-gvproxy": ("vz", "gvproxy", "192.168.127.254", 1500, "gvproxy's default MTU"),
    "vz-gvproxy-jumbo": ("vz", "gvproxy", "192.168.127.254", 65520, "MTU set by hand"),
    "vz-netd-dgram": ("vz", "--net-dgram", "192.168.5.2", None, "MTU 65520, --net-dgram"),
    "vz-netd-local": ("vz", "local", "192.168.5.2", None, "MTU 65520, netd in the VM's program"),
    "vz-netd": ("vz", "connect", "192.168.5.2", None, "MTU 65520, netd as its own process"),
    "qemu-slirp": ("qemu", "slirp", "10.0.2.2", 1500, "-netdev user"),
    "qemu-gvproxy": ("qemu", "gvproxy", "192.168.127.254", 1500, "gvproxy's default MTU"),
    "qemu-gvproxy-jumbo": ("qemu", "gvproxy", "192.168.127.254", 65520, "MTU set by hand, socket from netd --run"),
    "qemu-netd": ("qemu", "--net-dgram", "192.168.5.2", None, "MTU 65520, --net-dgram, netd --run"),
    "qemu-netd-stream": ("qemu", "--net-stream", "192.168.5.2", None, "MTU 65520, --net-stream, netd --run"),
}


def value(test, line):
    """Gbit/s, microseconds, or connections per second; None if it failed."""
    if test == "rr":
        m = re.search(r'"p50_us":([\d.]+)', line)
    elif test == "crr":
        m = re.search(r'"conn_per_sec":([\d.]+)', line)
    else:
        m = re.search(r"([\d.]+) Mbits/sec.*receiver", line)
        return round(float(m[1]) / 1000, 2) if m else None
    return float(m[1]) if m else None


class Procs(list):
    def add(self, argv, log, **kw):
        self.append(subprocess.Popen([str(a) for a in argv], stdout=open(log, "w"), stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, **kw))
        return self[-1]

    def stop(self):
        for p in reversed(self):
            p.terminate()
        for p in self:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def wait_for(what, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        if r := what():
            return r
        time.sleep(0.05)
    raise RuntimeError("timeout")


class Cpu(threading.Thread):
    """Watches the processor time of programs, and of all of the computer."""

    IDLE = 20  # seconds

    def __init__(self, log, **pids):
        super().__init__(daemon=True)
        self.log, self.pids, self.seen, self.samples, self.done = log, pids, {}, [], False
        self.lib = ctypes.CDLL(None)
        num = (ctypes.c_uint32 * 2)()
        self.lib.mach_timebase_info(num)
        self.unit = num[0] / num[1] / 1e9
        self.host = self.lib.mach_host_self()

    def total(self):
        ticks, n = (ctypes.c_uint32 * 4)(), ctypes.c_uint32(4)
        self.lib.host_statistics(self.host, 3, ticks, ctypes.byref(n))  # HOST_CPU_LOAD_INFO
        return (ticks[0] + ticks[1] + ticks[3]) / 100

    def program(self, pid):
        """Seconds, wakeups, bytes of memory."""
        r = (ctypes.c_uint64 * 12)()  # rusage_info_v0
        if self.lib.proc_pid_rusage(pid, 0, r):
            return 0, 0, 0
        return (r[2] + r[3]) * self.unit, r[4] + r[5], r[9]

    def run(self):
        while not self.done:
            now = time.time()
            self.samples.append((now, self.total(), {n: self.program(p) for n, p in self.pids.items()}))
            for m in re.findall(r"cmp (\w+) .*receiver|NETVM: a (idle)", self.log.read_text(errors="replace")):
                self.seen.setdefault(m[0] or m[1], now)
            time.sleep(0.05)

    def used(self, start, end):
        a, b = (min(self.samples, key=lambda s: abs(s[0] - t)) for t in (start, end))
        s = b[0] - a[0]
        out = {"all": (b[1] - a[1]) / s}
        for n in self.pids:
            out[n] = (b[2][n][0] - a[2][n][0]) / s
            out[n + "_wakeups"] = (b[2][n][1] - a[2][n][1]) / s
            out[n + "_mb"] = b[2][n][2] / 1e6
        return out

    def results(self, res, secs, before):
        """Per test: processors in use, less those in use before."""
        self.done = True
        self.join()
        for t, at in self.seen.items():
            u = self.used(at + 3, at + 3 + self.IDLE) if t == "idle" else self.used(at - secs, at - 0.05)
            u["all"] -= before
            res["cpu_" + t] = u


def before(secs=3):
    c = Cpu(None)
    a = c.total()
    time.sleep(secs)
    return (c.total() - a) / secs


def cpu_table(runs):
    show = lambda v, how: "–" if v is None else format(v, how)
    print("| | " + " | ".join(f"{t}: s/GB, network's own" for t in TESTS) + " | idle: network, wakeups/s | memory |\n|---|" + "---|" * (len(TESTS) + 2))
    for n, rs in runs.items():
        cells, mid = [], lambda f: statistics.median(v) if (v := [f(r) for r in rs if f(r) is not None]) else None
        for t in TESTS:
            per = lambda k: mid(lambda r: r[f"cpu_{t}"][k] / (r[t] / 8) if r.get(t) and f"cpu_{t}" in r and k in r[f"cpu_{t}"] else None)
            cells.append(f"{show(per('all'), '.2f')}, {show(per('net'), '.2f')}")
        idle = lambda k: mid(lambda r: r.get("cpu_idle", {}).get(k))
        cells.append(f"{show(idle('net'), '.3%')}, {show(idle('net_wakeups'), '.1f')}")
        cells.append(show(idle("net_mb"), ".0f") + " MB")
        print(f"| {n} | " + " | ".join(cells) + " |")


def servers(procs, w, ip, pre=()):
    # iperf3's server has been seen to exit after a test.
    procs.add([*pre, "sh", "-c", 'trap "kill \\$! 2>/dev/null; exit" TERM; while :; do "$0" -s -B "$1" & wait $!; done', IPERF3, ip],
              w / "iperf.log")
    procs.add([*pre, BIN / "nbench", "server", f"{ip}:7000"], w / "nbench.log")


def native(secs, pre=()):
    out = {}
    for t in TESTS:
        if t in ("rr", "crr"):
            argv = [BIN / "nbench", t, "127.0.0.1:7000", "5000" if t == "rr" else "2"]
        else:
            argv = [IPERF3, "-c", "127.0.0.1", "-t", str(secs), "-O", "1", "-f", "m", "-P", t[-1]] + ["-R"] * t.startswith("down")
        lines = subprocess.run([*pre, *argv], capture_output=True, text=True).stdout.splitlines()
        out[t] = value(t, ([x for x in lines if "receiver" in x or "{" in x] or [""])[-1])
    return out


def results(log):
    """What the guest has printed."""
    text = log.read_text(errors="replace")
    res = {}
    for t in TESTS:
        m = re.search(rf"cmp {t} (.*)", text)
        res[t] = value(t, m[1]) if m else None
    if m := re.search(r'cmp crr .*"secs":([\d.]+)', text):
        res["crr_secs"] = float(m[1])
    return res


def median(runs):
    return {n: {t: statistics.median(v) if (v := [r[t] for r in rs if r[t] is not None]) else None for t in TESTS}
            for n, rs in runs.items()}


def table(med, notes):
    base = med.get("native", {})
    print("| | " + " | ".join({"rr": "rr p50 µs", "crr": "conn/s"}.get(t, t) for t in TESTS) + " | |\n|---|" + "---|" * (len(TESTS) + 1))
    for n, m in med.items():
        cells = []
        for t in TESTS:
            v, b = m[t], base.get(t)
            share = f" ({v / b:.0%})" if v and b and n != "native" and t not in ("rr", "crr") else ""
            cells.append("failed" if v is None else f"{v:.1f}{share}" if t not in ("rr", "crr") else f"{v:.0f}")
        print(f"| {n} | " + " | ".join(cells) + f" | {notes[n]} |")


def measure(name, vztest, secs, crr=True, cpu=False):
    hyp, net, host, mtu, _ = WAYS[name]
    w = Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp"))  # socket paths have to be short
    procs = Procs()
    quiet = before() if cpu else 0
    try:
        if host != "router":
            servers(procs, w, "127.0.0.1")
            time.sleep(0.3)
        if not hyp:
            return native(secs)
        s = w / "a.sock"
        if net == "gvproxy":
            listen = f"unixgram://{s}" if hyp == "vz" else f"unix://{s}"
            procs.add([E["GVPROXY"], "-mtu", mtu, "-ssh-port", "-1", "-listen", f"unix://{w}/api.sock",
                       "-listen-vfkit" if hyp == "vz" else "-listen-qemu", listen], w / "net.log")
        elif net.startswith("--"):
            procs.add([BIN / "netd", net, s], w / "net.log")
        elif net == "connect":
            s = w / "control.sock"
            procs.add([BIN / "netd", "--control", s], w / "net.log")
        if net not in ("nat", "slirp", "local"):
            wait_for(s.exists)
        args = f"console={'hvc0' if hyp == 'vz' else 'ttyAMA0' if ARM else 'ttyS0'} rdinit=/init quiet no_timer_check role=a secs={secs} compare={host}{'' if crr else ' nocrr'} tests={','.join(TESTS)}"
        args += f" mtu={mtu}" if mtu else ""
        args += f" idle={Cpu.IDLE + 5}" if cpu else ""
        log = w / "guest.log"
        if hyp == "vz":
            link = net if net in ("nat", "connect", "local") else "socket"
            env = {**E, "MTU": str(mtu or 65535)}
            if net == "connect":
                env["NETD_CONTROL"] = str(s)
            vm = procs.add([vztest, E["KERNEL"], E["INITRD"], link, args, MAC, w / "a.sock", "-"], log, env=env)
        else:
            dev, run = f"virtio-net-pci,netdev=n0,mac={MAC},rx_queue_size=1024,romfile=", []
            if net == "slirp":
                nd = "user,id=n0"
            elif net == "gvproxy" and mtu == 1500:
                nd = f"stream,id=n0,addr.type=unix,addr.path={s}"
            else:
                run = [BIN / "netd", "--run", s, "--"]
                nd = "stream,id=n0,addr.type=fd,addr.str={fd}" if net in ("gvproxy", "--net-stream") else "dgram,id=n0,local.type=fd,local.str={fd}"
                dev += f",host_mtu={mtu}" if mtu else ""
            vm = procs.add([*run, QEMU, "-M", "virt" if ARM else "q35", "-accel", "hvf", "-cpu", "host", "-smp", "2", "-m", "1G", "-nodefaults",
                            "-nographic", "-serial", "stdio", "-netdev", nd, "-device", dev, "-kernel", E["KERNEL"],
                            "-initrd", E["INITRD"], "-append", args], log)
        if host == "router":
            # The address exists once the guest has it.
            servers(procs, w, wait_for(lambda: re.search(r"router ([\d.]+)", log.read_text(errors="replace")))[1])
        if cpu:
            # The last one is the VM's; before that, the network's.
            own = {"net": procs[2].pid} if net not in ("nat", "slirp", "local") else {}
            watch = Cpu(log, vm=vm.pid, **own)
            watch.start()
        try:
            vm.wait(8 * secs + 130)
        except subprocess.TimeoutExpired:
            pass
        res = results(log)
        if cpu:
            watch.results(res, secs, quiet)
        if any(res[t] is None for t in TESTS if crr or t != "crr"):
            print(f"{name}: incomplete, see {w}", file=sys.stderr)
        return res
    except (RuntimeError, KeyError) as e:
        print(f"{name}: {e!r}, see {w}", file=sys.stderr)
        return dict.fromkeys(TESTS)
    finally:
        procs.stop()


def build(w, vz):
    """Netd, and a program that runs a guest with vz, if that is wanted."""
    if not E.get("NO_BUILD"):
        subprocess.run(["cargo", "build", "--release", "-q", "-p", "netd", "-p", "nbench"], cwd=ROOT, check=True,
                       stderr=subprocess.DEVNULL)
    if not vz:
        return None
    if CARDS and "LIBNETDVZ" not in E:
        E["LIBNETDVZ"] = str(w / "libnetdvz.dylib")
        subprocess.run([ROOT / "go/build.sh", "--vz", E["LIBNETDVZ"]], check=True)
    out = w / "vztest"
    subprocess.run([E.get("GO", "go"), "build", "-o", out, "./internal/vztest"], cwd=ROOT / "go", check=True)
    subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", ROOT / "go/example/vz/vz.entitlements", out], check=True,
                   stderr=subprocess.DEVNULL)
    return out


def possible(name):
    hyp, net, *_ = WAYS[name]
    return ((net not in ("local", "connect") or CARDS) and (net != "gvproxy" or "GVPROXY" in E)
            and (hyp != "qemu" or shutil.which(QEMU) is not None))

def first_line(argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True)
        return (r.stdout + r.stderr).splitlines()[0]
    except (OSError, IndexError):
        return "not found"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ways", nargs="*", metavar="CONTENDER", help=", ".join(WAYS))
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--secs", type=int, default=2)
    ap.add_argument("--out")
    ap.add_argument("--cpu", action="store_true")
    a = ap.parse_args()
    if a.cpu:
        TESTS[4:] = []
    a.ways = a.ways or [n for n in WAYS if possible(n)]
    vztest = build(Path(tempfile.mkdtemp(prefix="nc-", dir="/tmp")), any(WAYS[n][0] == "vz" for n in a.ways))
    runs = {n: [] for n in a.ways}
    for i in range(a.rounds):
        for n in a.ways:
            runs[n].append(measure(n, vztest, a.secs, all(r.get("crr_secs", 0) < 10 for r in runs[n]), a.cpu))
            print(f"round {i + 1} {n}: {runs[n][-1]}", file=sys.stderr, flush=True)
    med = median(runs)
    if a.out:
        about = {
            "date": time.strftime("%Y-%m-%d"),
            "cpu": first_line(["sysctl", "-n", "machdep.cpu.brand_string"]),
            "macos": first_line(["sw_vers", "-productVersion"]),
            "qemu": first_line([QEMU, "--version"]),
            "gvproxy": first_line([E.get("GVPROXY", "gvproxy"), "-version"]),
            "iperf3": first_line([IPERF3, "--version"]),
            "netd": first_line(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"]),
        }
        Path(a.out).write_text(json.dumps({"about": about, "median": med, "runs": runs}, indent=1) + "\n")
    if a.cpu:
        cpu_table({n: rs for n, rs in runs.items() if WAYS[n][0]})
    table(med, {n: w[4] for n, w in WAYS.items()})


if __name__ == "__main__":
    main()
