#!/usr/bin/env python3
"""Tries guest settings and netd sizes on one machine, and profiles both sides.

Needs what run.py needs. Results go to bench/work/tune.json, profiles to
bench/work/perf-*.txt.
"""

import functools
import json
import subprocess
import sys
import time

import run
from run import BIN, NBENCH_PORT, W, log

TESTS = {"up1": [], "down1": ["-R"], "up4": ["-P", "4"], "down4": ["-R", "-P", "4"]}
SECS = 3
NIC = "N=$(ls /sys/class/net | grep '^en' | head -1); Q=/sys/class/net/$N/queues; "
# name: (apply, undo, command prefix for iperf3)
GUEST = {
    "plain": ("", "", []),
    "threaded-napi": (NIC + "echo 1 > /sys/class/net/$N/threaded", NIC + "echo 0 > /sys/class/net/$N/threaded", []),
    "rps": (NIC + "for f in $Q/rx-*/rps_cpus; do echo 3 > $f; done", NIC + "for f in $Q/rx-*/rps_cpus; do echo 0 > $f; done", []),
    "app-cpu0": ("", "", ["taskset", "-c", "0"]),
    "app-cpu1": ("", "", ["taskset", "-c", "1"]),
    "rmem": ("sysctl -w net.ipv4.tcp_rmem='4096 1048576 33554432'", "sysctl -w net.ipv4.tcp_rmem='4096 131072 6291456'", []),
}
# name: (queue pairs, environment of netd, arguments, guest settings, repeats)
NETD = {
    "1q": (1, {}, [], list(GUEST), 2),
    "2q": (2, {}, [], ["plain", "threaded-napi", "app-cpu0", "app-cpu1"], 2),
    "1q-tx128k": (1, {"NETD_TX_BATCH": "131072"}, [], ["plain"], 2),
    "1q-tx256k": (1, {"NETD_TX_BATCH": "262144"}, [], ["plain"], 2),
    "1q-rx128k": (1, {"NETD_RX_BATCH": "130960"}, [], ["plain"], 2),
    "1q-rx1m": (1, {"NETD_RX_BATCH": "1047680"}, [], ["plain"], 2),
    "1q-inflight512k": (1, {"NETD_MAX_INFLIGHT": "524288"}, [], ["plain"], 2),
    "1q-inflight1m": (1, {"NETD_MAX_INFLIGHT": "1048576"}, [], ["plain"], 2),
    "1q-nopoll": (1, {}, ["--busy-poll-us", "0"], ["plain"], 2),
}


def iperf(g, prefix, extra):
    argv = ["timeout", "-k", "5", "25"] + prefix + run.iperf_args("192.168.5.2", 5201, extra, SECS)
    _, out, err = g.run(argv, timeout=40, check=False)
    return run.iperf_gbps(out or err)


def profile(g, tag):
    """Where the time goes, in the guest and on the host."""
    rc, out, err = g.run("export DEBIAN_FRONTEND=noninteractive; apt-get update -qq; "
                         "apt-get install -y -qq linux-tools-$(uname -r) 2>&1 | tail -3; perf --version", timeout=300, check=False)
    log("guest perf:", (out + err)[-200:])
    g.run("sysctl -w kernel.kptr_restrict=0 kernel.perf_event_paranoid=-1", check=False)
    for t, extra in TESTS.items():
        host = subprocess.Popen(["sudo", "perf", "record", "-q", "-e", "cpu-clock", "-F", "999", "-a", "-g", "-o", "/tmp/perf.data",
                                 "--", "sleep", "5"], stderr=subprocess.DEVNULL)
        g.run("(sleep 1; perf record -q -e cpu-clock -F 999 -a -g -o /tmp/p.data -- sleep 3) >/dev/null 2>&1 &", check=False)
        speed = iperf(g, [], extra)
        host.wait()
        time.sleep(1)
        with open(W / f"perf-{tag}-{t}.txt", "w") as f:
            f.write(f"{t} {speed} Gbps\n\n== host, by process\n")
            rep = ["sudo", "perf", "report", "-i", "/tmp/perf.data", "--stdio", "--no-children", "-g", "none", "--percent-limit", "0.7"]
            for keys in ("comm", "comm,sym"):
                f.write(subprocess.run(rep + ["--sort", keys], capture_output=True, text=True).stdout)
            f.write("\n== guest\n")
            for keys in ("cpu,comm", "cpu,comm,sym"):
                f.write(g.run(f"perf report -i /tmp/p.data --stdio --no-children -g none --percent-limit 0.7 --sort {keys} 2>/dev/null",
                              check=False)[1])
            f.write(g.run("grep -E 'virtio|CPU' /proc/interrupts; nstat -az | grep -E 'Drop|Prune|Collapsed|Retrans' | grep -v ' 0 '",
                          check=False)[1])


def main():
    server = subprocess.Popen(["iperf3", "-s", "-p", "5201"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    nb = subprocess.Popen([BIN / "nbench", "server", f"0.0.0.0:{NBENCH_PORT}"])
    args = type("Args", (), {"vcpus": 2, "secs": SECS})
    results = {}

    def note(name, t, v):
        results.setdefault(name, {}).setdefault(t, []).append(v)
        (W / "tune.json").write_text(json.dumps(results, indent=1))

    try:
        for t, extra in TESTS.items():
            for _ in range(2):
                out = subprocess.run(["taskset", "-c", "0,1"] + run.iperf_args("127.0.0.1", 5201, extra, SECS), capture_output=True, text=True)
                note("host loopback", t, run.iperf_gbps(out.stdout))
        for name, (queues, env, extra_args, settings, repeats) in NETD.items():
            procs = []
            c = run.NetdNet(procs, "@" + ",".join(extra_args))
            c.name = "tune-" + name
            c.queues = queues
            spawn = functools.partial(run.NetdNet.spawn, c)
            c.spawn = lambda argv, log_name, env=None, spawn=spawn, extra=env: spawn(argv, log_name, dict(env or {}, **extra))
            overlay = None
            try:
                c.start_backend()
                _, g, overlay = run.boot(c, c.name, c.qemu_net(), args)
                run.guest_wait_ipv4(g)
                for _ in range(repeats):
                    for s in settings:
                        apply, undo, prefix = GUEST[s]
                        if apply:
                            g.run(apply)
                        for t, extra in TESTS.items():
                            h = run.host_cpu_sample()
                            try:
                                v = iperf(g, prefix, extra)
                            except Exception as e:
                                log(f"{name} {s} {t}: {e}")
                                v = None
                            note(f"{name} {s}", t, v)
                            note(f"{name} {s}", t + " cores", run.host_busy(h, run.host_cpu_sample()))
                        if undo:
                            g.run(undo)
                        log(name, s, {k: v[-1] for k, v in results[f"{name} {s}"].items()})
                if name in ("1q", "2q"):
                    profile(g, name)
            except Exception as e:
                log(f"{name} FAILED: {e}")
            finally:
                for p in reversed(procs):
                    p.terminate()
                for p in procs:
                    p.wait(10)
                if overlay:
                    overlay.unlink(missing_ok=True)
    finally:
        server.terminate()
        nb.terminate()
    for name, r in results.items():
        print(name.ljust(26), *(f"{k}={'/'.join(map(str, v))}" for k, v in r.items()))


if __name__ == "__main__":
    sys.exit(main())
