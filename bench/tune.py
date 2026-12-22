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
}
# name: (queue pairs, environment of netd, options, guest settings, repeats)
# Options: huge (guest memory in huge pages), noinit (guest does not zero
# pages on allocation), profile (in the first round), ringN (receive ring size).
NETD = {
    "1q": (1, {}, "profile", ["plain"], 2),
    "rcv512k": (1, {"NETD_RCVBUF": "524288"}, "", ["plain"], 2),
    "rcv1m": (1, {"NETD_RCVBUF": "1048576"}, "", ["plain"], 2),
    "rcv2m": (1, {"NETD_RCVBUF": "2097152"}, "", ["plain"], 2),
    "inflight512k": (1, {"NETD_MAX_INFLIGHT": "524288"}, "", ["plain"], 2),
    "snd256k": (1, {"NETD_SNDBUF": "262144"}, "", ["plain"], 2),
    "snd1m": (1, {"NETD_SNDBUF": "1048576"}, "", ["plain"], 2),
    "ring256": (1, {}, "ring256", ["plain"], 2),
    "ring256-rcv1m": (1, {"NETD_RCVBUF": "1048576"}, "ring256", ["plain"], 2),
    "huge": (1, {}, "huge", ["plain"], 2),
}
ROUNDS = 2
MEM = "memory-backend-memfd,id=mem,size=2048M,share=on"


COPY = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(void) {
    int offs[] = {0, 1, 8, 16, 32, 63, 64, 128, 512, 2048, 4032, 4064, 4088, 4095};
    char *a = aligned_alloc(4096, 1 << 21), *b = aligned_alloc(4096, 1 << 21);
    memset(a, 1, 1 << 21); memset(b, 1, 1 << 21);
    for (int k = 0; k < 2; k++) for (int i = 0; i < 14; i++) {
        struct timespec t, u; long n = 0; double s;
        clock_gettime(CLOCK_MONOTONIC, &t);
        do {
            for (int j = 0; j < 15; j++) {
                char *src = a + j * 65536 + (k ? offs[i] : 0), *dst = b + j * 65536 + (k ? 0 : offs[i]); long c = 65536;
                asm volatile("rep movsb" : "+S"(src), "+D"(dst), "+c"(c) : : "memory");
                n += 65536;
            }
            clock_gettime(CLOCK_MONOTONIC, &u); s = u.tv_sec - t.tv_sec + 1e-9 * (u.tv_nsec - t.tv_nsec);
        } while (s < 0.05);
        printf("%s+%d=%.1f ", k ? "src" : "dst", offs[i], n / s / 1e9);
    }
    puts("GB/s");
}
"""


def copy_speed():
    """Kernels copy with rep movsb, whose speed depends on the alignment."""
    subprocess.run(["gcc", "-O2", "-x", "c", "-", "-o", "/tmp/copy"], input=COPY, text=True, check=True)
    log("rep movsb:", subprocess.run(["/tmp/copy"], capture_output=True, text=True).stdout.strip())


def host_huge(on):
    subprocess.run(["sudo", "sysctl", "-w", f"vm.nr_hugepages={1100 if on else 0}"], check=True)


def reboot_noinit(g):
    g.run("mkdir -p /etc/default/grub.d; echo 'GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX init_on_alloc=0\"' "
          "> /etc/default/grub.d/99-noinit.cfg; update-grub 2>&1; sync")
    g.run("(sleep 1; systemctl reboot) >/dev/null 2>&1 &")
    time.sleep(8)
    g.wait()
    run.guest_wait_ipv4(g)
    if "init_on_alloc=0" not in g.run("cat /proc/cmdline")[1]:
        raise RuntimeError("the guest did not take the new command line")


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
        profile_one(g, tag, t, extra)


def profile_one(g, tag, t, extra):
    # Single downloads are sometimes much slower: catch that.
    worst = None
    for _ in range(5 if t == "down1" else 1):
        host = subprocess.Popen(["sudo", "perf", "record", "-q", "-e", "cpu-clock", "-F", "999", "-a", "-g", "-o", "/tmp/perf.data",
                                 "--", "sleep", "5"], stderr=subprocess.DEVNULL)
        g.run("(sleep 1; perf record -q -e cpu-clock -F 999 -a -g -o /tmp/p.data -- sleep 3) >/dev/null 2>&1 &", check=False)
        speed = iperf(g, [], extra)
        host.wait()
        time.sleep(1)
        if worst is not None and speed >= worst:
            continue
        worst = speed
        with open(W / f"perf-{tag}-{t}.txt", "w") as f:
            f.write(f"{t} {speed} Gbps\n\n== host, by process\n")
            rep = ["sudo", "perf", "report", "-i", "/tmp/perf.data", "--stdio", "--no-children", "-g", "none", "--percent-limit", "0.3"]
            for keys in ("comm", "comm,sym"):
                f.write(subprocess.run(rep + ["--sort", keys], capture_output=True, text=True).stdout)
            f.write("\n== netd alone\n")
            alone = [a if a != "0.3" else "0.05" for a in rep] + ["--comm", "netd-worker,netd-writer", "--sort", "sym"]
            f.write(subprocess.run(alone, capture_output=True, text=True).stdout)
            f.write("\n== guest\n")
            for keys in ("cpu,comm", "cpu,comm,sym"):
                f.write(g.run(f"perf report -i /tmp/p.data --stdio --no-children -g none --percent-limit 0.7 --sort {keys} 2>/dev/null",
                              check=False)[1])
            f.write(g.run("grep -E 'virtio|CPU' /proc/interrupts; nstat -az | grep -E 'Drop|Prune|Collapsed|Retrans' | grep -v ' 0 '",
                          check=False)[1])


def main():
    copy_speed()
    log(subprocess.run("sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem", shell=True, capture_output=True, text=True).stdout)
    # The sizes to try must not hit the system's limit for fixed ones.
    subprocess.run(["sudo", "sysctl", "-w", "net.core.rmem_max=8388608", "net.core.wmem_max=8388608"], check=True)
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
        for rnd, (name, (queues, env, options, settings, repeats)) in [(r, x) for r in range(ROUNDS) for x in NETD.items()]:
            procs = []
            c = run.NetdNet(procs)
            c.name = "tune-" + name
            c.queues = queues
            c.ring = next((int(o[4:]) for o in options.split() if o.startswith("ring")), 1024)
            spawn = functools.partial(run.NetdNet.spawn, c)
            c.spawn = lambda argv, log_name, env=None, spawn=spawn, extra=env, name=name, opts=options, rnd=rnd: spawn(
                [MEM + ",hugetlb=on,hugetlbsize=2M" if a == MEM and "huge" in opts else a for a in argv],
                f"tune-{name}-{rnd}-{log_name}", dict(env or {}, **extra))
            overlay = None
            try:
                host_huge("huge" in options)
                c.start_backend()
                _, g, overlay = run.boot(c, c.name, c.qemu_net(), args)
                run.guest_wait_ipv4(g)
                if "noinit" in options:
                    reboot_noinit(g)
                log(name, "guest:", g.run("dmesg | grep -i 'auto-init'; uname -r", check=False)[1].strip())
                log(name, "host:", subprocess.run("grep -i -E 'HugePages_(Total|Free)' /proc/meminfo; sudo dmesg | grep -i auto-init; uname -r", shell=True,
                                                  capture_output=True, text=True).stdout.replace("\n", " "))
                for _ in range(repeats):
                    for s in settings:
                        apply, undo, prefix = GUEST[s]
                        if apply and g.run(apply, check=False)[0] != 0:
                            log(f"{name} {s}: not available")
                            continue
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
                            g.run(undo, check=False)
                        log(name, s, {k: v[-1] for k, v in results[f"{name} {s}"].items()})
                if "profile" in options and rnd == 0:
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
