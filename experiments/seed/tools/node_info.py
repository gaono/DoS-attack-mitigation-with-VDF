#!/usr/bin/env python3
"""Facts of one SEED node, read inside the node (comparison mode, decision D-6).

    python3 experiments/seed/tools/node_info.py <node-name> [--route-to IP] \\
        > <run>/nodes/<node-name>.json

Run as the node's first start command, before its server or clients. Standard
library only, and nothing is imported from the repository: the facts must not
depend on the code under test. A fact that cannot be read is null and named in
"unreadable"; the script never fails on one.

C5 (docs/plan_multihost.md E11): the node's hostname and the IPv4 address of each of its
interfaces; with --route-to (a client node, the server's address) also the source address
the kernel picks toward it, source_ip_to_server: a UDP socket's connect sends no packet.
"""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import socket
import ssl
import struct
import sys
import time

LIBEQUIX = "/opt/equix/lib/libequix.so"
CPU_FLAGS = ("ssse3", "sse4_1", "sse4_2", "aes", "avx", "avx2", "bmi1", "bmi2", "avx512f")
SIOCGIFADDR = 0x8915            # Linux ioctl: the IPv4 address of an interface


def _read(path):
    with open(path, "r", encoding="ascii", errors="replace") as fh:
        return fh.read().strip()


def ipv4_addresses():
    """{interface: IPv4 address} of every interface that has one."""
    out = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _index, name in socket.if_nameindex():
            try:
                packed = fcntl.ioctl(s.fileno(), SIOCGIFADDR,
                                     struct.pack("256s", name.encode()[:15]))
            except OSError:         # an interface without an IPv4 address
                continue
            out[name] = socket.inet_ntoa(packed[20:24])
    return out


def source_ip_to(address):
    """The local address the kernel picks toward ``address`` (connect sends nothing)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((address, 9))
        return s.getsockname()[0]


def collect(name, route_to=None):
    facts, unreadable = {"node": name}, []

    def fact(key, fn):
        try:
            facts[key] = fn()
        except Exception as exc:  # a missing fact is recorded, never fatal
            facts[key] = None
            unreadable.append(f"{key}: {type(exc).__name__}: {exc}")

    facts["utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    facts["python"] = sys.version.split()[0]
    facts["python_build"] = sys.version
    facts["python_executable"] = sys.executable
    facts["openssl"] = ssl.OPENSSL_VERSION
    facts["machine"] = platform.machine()
    facts["kernel"] = platform.release()

    def pycryptodome():
        import Crypto
        return Crypto.__version__
    fact("pycryptodome", pycryptodome)
    fact("os_release", lambda: dict(
        line.split("=", 1) for line in _read("/etc/os-release").splitlines()
        if "=" in line).get("PRETTY_NAME", "").strip('"'))
    fact("sched_getaffinity", lambda: sorted(os.sched_getaffinity(0)))
    fact("cgroup_cpuset_cpus_effective",
         lambda: _read("/sys/fs/cgroup/cpuset.cpus.effective"))
    fact("cgroup_cpu_max", lambda: _read("/sys/fs/cgroup/cpu.max"))
    fact("cgroup_memory_max", lambda: _read("/sys/fs/cgroup/memory.max"))

    def cpu():
        model, flags = None, set()
        for line in _read("/proc/cpuinfo").splitlines():
            if line.startswith("model name") and model is None:
                model = line.split(":", 1)[1].strip()
            if line.startswith("flags") and not flags:
                flags = set(line.split(":", 1)[1].split())
        return {"model": model, "flags": sorted(f for f in CPU_FLAGS if f in flags)}
    fact("cpu", cpu)

    def libequix():
        if not os.path.exists(LIBEQUIX):
            return None
        with open(LIBEQUIX, "rb") as fh:
            return {"path": LIBEQUIX, "sha256": hashlib.sha256(fh.read()).hexdigest()}
    fact("libequix", libequix)
    fact("hostname", socket.gethostname)
    fact("ipv4_addresses", ipv4_addresses)
    if route_to is not None:
        facts["route_to"] = route_to
        fact("source_ip_to_server", lambda: source_ip_to(route_to))
    facts["unreadable"] = unreadable
    return facts


def main(argv):
    p = argparse.ArgumentParser(prog="node_info.py",
                                description="Facts of one SEED node, as JSON on stdout.")
    p.add_argument("node")
    p.add_argument("--route-to", default=None,
                   help="also record the source address toward this IPv4 address (C5)")
    args = p.parse_args(argv[1:])
    print(json.dumps(collect(args.node, args.route_to), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
