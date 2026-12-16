#!/usr/bin/env python3
"""
Generate output/docker-compose.override.yml for the ATTACK experiment.

Different from the baseline version in three ways that matter:

  1. Attacker and legit client are NOT the same category. The adversary
     model gives the attacker two dedicated cores against a single-core
     defender and a single-core legitimate client. Treating both as
     generic "clients" and handing each one core silently discards that
     model -- the two solver processes then contend on one core and the
     measured rate reports the scheduler, not the mechanism.

  2. Routers get their own core. In the baseline they sat with the
     server because they forwarded a trickle. Under attack they forward
     the flood, so leaving them on core 0 means attack traffic competes
     with verification -- the defender is slowed by the attack through a
     path that has nothing to do with the mechanism.

  3. It refuses to run if the allocation does not fit, rather than
     quietly overlapping.

Allocation on a 6-core host:

    core 0     vdf-server                 defender, 1 core
    core 1     legit-1                    legitimate client, 1 core
    cores 2-3  attacker-1                 adversary, 2 cores
    core 4     all routers + IX           network infrastructure
    core 5     control, map, host         never part of the sample

Usage (after render, before build):
    python3 experiments/seed/topologies/make_cpuset_override_attack.py output 6

Comparison layout (COMPARISON=1 runs; owner decisions D-2, D-7, OD-1 and docs/plan_multihost.md
C3): every container is classified by its exact seedemu name (as{asn}{role}-{name}-{ip}).
Each host of the campaign manifest, at its AS and IP, takes its cpus of the cpu_map for k
attacker cores; the routers, the IX route server and seedemu's base-image dummy services
(unnamed, built from dummies/<md5>; B0) take the infra cpus; any other container, a container
the manifest does not name, or a manifest host without a container, is refused.
manifest_version 10 keeps the D-2 layout:

    python3 experiments/seed/topologies/make_cpuset_override_attack.py output 6 \
        --attacker-k K [--equix-lib-dir ~/.local/opt/equix/lib]

    core 0         vdf-server, alone
    core 1         legit-1, all routers + IX, the internet map
                   (and, on the host, the monitor and the other tools)
    cores 2..1+K   attacker-1, K in the manifest's attacker_k_allowed (1, 2, 4)

--equix-lib-dir adds a read-only bind of that directory at /opt/equix/lib
(where the Equi-X backend's default path resolves inside a node) to the
server, legit and attacker services.

Under a schema-7 campaign manifest (v11) every legit and attacker service also gets
CLIENT_SYSCTLS (X1, the laptop rehearsal's RH-3), the same block in every arm, defended and
defense-off; the server, the routers, the IX and the dummy services get none.
"""

import argparse
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------- layout
# Edit here, not in the code below. Values are cpuset strings.
CORE_SERVER = '0'
CORE_LEGIT = '1'
CORE_ATTACKER = '2-3'      # the adversary model: two cores
CORE_INFRA = '4'           # routers, IX
CORE_SHARED = '5'          # control, internet map, host activity

# Comparison layout (D-2, OD-1): the campaign manifest's cpu_map, never a constant here.
# X1 (RH-3; schema 7 only): the client containers' outgoing connections, namespaced sysctls of
# each container's own network namespace. A defense-off baseline opens about 10^3 connections a
# second, which the defaults (ports 32768-60999, TIME_WAIT reuse on loopback only, 60 s in
# TIME_WAIT: about 470 a second) exhaust within a minute; the full range with reuse after 1 s
# does not.
CLIENT_SYSCTLS = (('net.ipv4.ip_local_port_range', '1024 65535'),
                  ('net.ipv4.tcp_tw_reuse', '1'))
EQUIX_LIB_MOUNT = '/opt/equix/lib'
EQUIX_LIB_NAME = 'libequix.so'
CAMPAIGN_MANIFEST_DEFAULT = Path(__file__).resolve().parents[1] / 'campaign_manifest.json'
SEED_LIB = Path(__file__).resolve().parents[1] / 'lib'   # seed_arms, imported by name


def parse_services(compose_text):
    """
    Extract (service_key, container_name) from a rendered SEED compose
    file without requiring PyYAML.

    The indent width under `services:` is not assumed: the first key
    encountered establishes the level, and only keys at exactly that
    level count as services. Otherwise nested keys such as `build:` and
    `deploy:`, which also end in a bare colon, get collected as
    containers and the override pins things that do not exist.
    """
    services = []
    in_services = False
    service_indent = None

    for line in compose_text.splitlines():
        if re.match(r'^services:\s*$', line):
            in_services = True
            continue
        if in_services and line and not line[0].isspace():
            break
        if not in_services or not line.strip() or line.lstrip().startswith('#'):
            continue

        m = re.match(r'^(\s+)([A-Za-z0-9_.-]+):\s*$', line)
        if m:
            indent = len(m.group(1).expandtabs(4))
            if service_indent is None:
                service_indent = indent
            if indent == service_indent:
                services.append([m.group(2), None])
                continue

        m = re.match(r'^\s+container_name:\s*(\S+)', line)
        if m and services:
            services[-1][1] = m.group(1)

    return [(k, n or k) for k, n in services]


def classify(name):
    """
    server | legit | attacker | infra | control

    Attacker is checked before legit so a name containing both cannot be
    misfiled as legitimate traffic.
    """
    low = name.lower()
    if 'control' in low or 'internet_map' in low or 'internet-map' in low:
        return 'control'
    if 'attacker' in low:
        return 'attacker'
    if 'vdf-server' in low or 'vdf_server' in low:
        return 'server'
    if 'legit' in low:
        return 'legit'
    return 'infra'


CORE_OF = {
    'server': CORE_SERVER,
    'legit': CORE_LEGIT,
    'attacker': CORE_ATTACKER,
    'infra': CORE_INFRA,
    'control': CORE_SHARED,
}


def pilot_cpusets(services):
    """{service key: (kind, cpuset)} of the pilot layout (the constants above), for exactly
    one legit and one attacker host."""
    kinds = [classify(n) for _, n in services]
    n_legit = kinds.count('legit')
    n_attacker = kinds.count('attacker')

    # The allocation above is written for exactly one of each. More than
    # one would share a core set, which is the contention this script
    # exists to prevent, so refuse rather than produce a quiet overlap.
    if n_legit != 1 or n_attacker != 1:
        sys.exit(
            f'FATAL: expected exactly 1 legit host and 1 attacker host, '
            f'found {n_legit} and {n_attacker}.\n'
            f'  The attack experiment pins one core to the legitimate\n'
            f'  client and two to the adversary. Additional hosts would\n'
            f'  share those cores and contend, which is exactly what the\n'
            f'  isolation is for. Fix the topology, or edit the layout\n'
            f'  constants at the top of this script deliberately.'
        )
    return {key: (kind, CORE_OF[kind]) for (key, _), kind in zip(services, kinds)}


# seedemu's container names (compiler/Docker.py, namingScheme as{asn}{role}-{name}-{ip}):
# role h is a host, r and brd a router, rs a route server, cs a control service.
_SEED_NAME_RE = re.compile(r'^as(\d+)(h|rs|brd|r|cs)-(.+)-(\d{1,3}(?:\.\d{1,3}){3})$')
INFRA_ROLES = ('r', 'brd', 'rs')

# B0: seedemu's base-image dummy services (compiler/Docker.py, _makeDummies and the
# compose_dummy template), one per image the nodes build FROM: keyed and tagged by the md5 of
# the image name, built from dummies/<md5>, with no container_name. docker compose up starts
# them as well; their /bin/bash exits at once.
_SEED_DUMMY_KEY_RE = re.compile(r'^[0-9a-f]{32}$')
_SERVICE_FIELD_RE = re.compile(r'^\s+(container_name|image|dockerfile):\s*(\S*)')


def seedemu_dummies(compose_text):
    """The keys of seedemu's base-image dummy services in a rendered compose file: services
    keyed by an md5 digest, built from dummies/<key> and tagged <key>, with no container_name.
    Services are found by the indent rule of parse_services."""
    fields = {}
    key = service_indent = None
    in_services = False
    for line in compose_text.splitlines():
        if re.match(r'^services:\s*$', line):
            in_services = True
            continue
        if in_services and line and not line[0].isspace():
            break
        if not in_services or not line.strip() or line.lstrip().startswith('#'):
            continue
        m = re.match(r'^(\s+)([A-Za-z0-9_.-]+):\s*$', line)
        if m:
            indent = len(m.group(1).expandtabs(4))
            if service_indent is None:
                service_indent = indent
            if indent == service_indent:
                key = m.group(2)
                fields[key] = {}
                continue
        m = _SERVICE_FIELD_RE.match(line)
        if m and key is not None:
            fields[key][m.group(1)] = m.group(2)
    return {key for key, f in fields.items()
            if _SEED_DUMMY_KEY_RE.match(key) and 'container_name' not in f
            and f.get('image') == key and f.get('dockerfile') == f'dummies/{key}'}


def comparison_cpusets(services, k, manifest_path, dummies=frozenset()):
    """({service key: (kind, cpuset)}, cores needed, {service key: hostname}, {the service keys
    that get CLIENT_SYSCTLS}) of the comparison layout (OD-1, C3): every container by its exact
    seedemu name. Under a schema-7 manifest (X1) the last set is every legit and attacker
    service, else empty. A host (role h)
    must be a host of the campaign manifest, at that host's AS and IP, and takes its cpus of
    the cpu_map for k attacker cores (kind server, legit or attacker); the routers and the
    route server take the infra cpus, and so do seedemu's base-image dummy services, the keys
    ``dummies`` (seedemu_dummies) that have no container name (kind dummy; docs/plan_multihost.md
    9.7 (i): every container on its map cpus); every manifest host has exactly one container.
    From manifest_version 11 (C5, OD-11) every host's container is named after the host, which
    fixes the clients' effective RNG seeds (MH-02). Anything else is refused (SystemExit)
    before anything is written."""
    if SEED_LIB.is_dir() and str(SEED_LIB) not in sys.path:
        sys.path.insert(0, str(SEED_LIB))
    import seed_arms  # experiments/seed/lib (SEED_LIB)
    try:
        campaign = seed_arms.load_campaign_manifest_file(manifest_path)
    except seed_arms.ArmConfigError as exc:
        sys.exit(f'FATAL: {exc}')
    allowed = campaign['workers']['attacker_k_allowed']
    if k not in allowed:
        sys.exit(f'FATAL: --attacker-k: k={k} is not supported: the campaign manifest '
                 f'{manifest_path} allows {", ".join(map(str, allowed))} '
                 f'(workers.attacker_k_allowed, each with attacker cpus in its cpu_map)')
    try:
        cpu_map = seed_arms.campaign_cpu_map(campaign, k)
    except seed_arms.ArmConfigError as exc:
        sys.exit(f'FATAL: {exc}')
    hosts = seed_arms.campaign_hosts(campaign)
    by_name = {hosts['server']['name']: ('server', hosts['server'])}
    by_name.update({h['name']: (role, h) for role in ('legit', 'attacker') for h in hosts[role]})
    out, seen, problems = {}, set(), []
    for key, name in services:
        if key in dummies and name == key:
            out[key] = ('dummy', cpu_map['infra'])
            continue
        m = _SEED_NAME_RE.match(name)
        if m is None:
            problems.append(f'{name!r} is not a seedemu container name '
                            f'(as<asn><role>-<name>-<ip>)')
            continue
        asn, role, host, ip = int(m.group(1)), m.group(2), m.group(3), m.group(4)
        if role in INFRA_ROLES:
            out[key] = ('infra', cpu_map['infra'])
            continue
        if role != 'h':
            problems.append(f'{name}: role {role!r} is not a host, a router or the route server')
            continue
        if host not in by_name:
            problems.append(f'{name}: {host} is not a host of the campaign manifest')
            continue
        kind, spec = by_name[host]
        if (asn, ip) != (spec['asn'], spec['ip']):
            problems.append(f'{name}: {host} is AS {asn} at {ip} here, AS {spec["asn"]} at '
                            f'{spec["ip"]} in the campaign manifest')
            continue
        if host in seen:
            problems.append(f'{name}: a second container of {host}')
            continue
        seen.add(host)
        out[key] = (kind, cpu_map[host if kind != 'server' else 'server'])
    for host, (_kind, spec) in by_name.items():
        if host not in seen:
            problems.append(f'the campaign manifest names {host} ({spec["ip"]}), which the '
                            f'compose file has no container for')
    if problems:
        sys.exit(f'FATAL: the compose file does not match the campaign manifest '
                 f'{manifest_path}:\n  ' + '\n  '.join(problems))
    print(f'[*] cpusets from the campaign manifest {manifest_path}')
    needed = 1 + max(max(cpus) for _kind, cpus in out.values())
    hostnames = {key: _SEED_NAME_RE.match(name).group(3) for key, name in services
                 if out[key][0] in ('server', 'legit', 'attacker')} \
        if seed_arms.evidence_v11(campaign) else {}
    sysctl_keys = {key for key, (kind, _cpus) in out.items() if kind in ('legit', 'attacker')} \
        if seed_arms.time_bounded_campaign(campaign) else set()
    return {key: (kind, seed_arms.cpuset_text(cpus)) for key, (kind, cpus) in out.items()}, \
        needed, hostnames, sysctl_keys


def parse_args(argv):
    p = argparse.ArgumentParser(description='Pin the attack topology to CPU cores.')
    p.add_argument('out_dir', nargs='?', default='output')
    p.add_argument('ncores', nargs='?', type=int, default=6)
    p.add_argument('--attacker-k', default=None,
                   help="comparison layout: the campaign manifest's cpu_map for k attacker "
                        'cores (D-2 in manifest_version 10: the attacker on cores 2..1+k)')
    p.add_argument('--equix-lib-dir', default=None,
                   help='comparison layout: bind this directory read-only at '
                        f'{EQUIX_LIB_MOUNT} on the server and the clients')
    p.add_argument('--campaign-manifest', default=str(CAMPAIGN_MANIFEST_DEFAULT),
                   help='comparison layout: the campaign manifest whose cpu_map gives the '
                        'cpusets (F-18, OD-1; default: the one in experiments/seed/)')
    args = p.parse_args(argv)
    if args.attacker_k is not None:
        try:
            args.attacker_k = int(args.attacker_k)
        except ValueError:
            sys.exit(f'FATAL: --attacker-k must be an integer, got {args.attacker_k!r}')
    if args.equix_lib_dir is not None:
        if args.attacker_k is None:
            sys.exit('FATAL: --equix-lib-dir applies to the comparison layout only '
                     '(give --attacker-k)')
        lib = os.path.join(args.equix_lib_dir, EQUIX_LIB_NAME)
        if not os.path.isfile(lib):
            sys.exit(f'FATAL: --equix-lib-dir: {lib} not found')
    return args


def main():
    args = parse_args(sys.argv[1:])
    out_dir = Path(args.out_dir)
    ncores = args.ncores

    compose = out_dir / 'docker-compose.yml'
    if not compose.exists():
        sys.exit(f'FATAL: {compose} not found -- render the topology first')

    compose_text = compose.read_text()
    services = parse_services(compose_text)
    if not services:
        sys.exit(f'FATAL: no services parsed from {compose}')

    hostnames, sysctl_keys = {}, set()
    if args.attacker_k is None:
        cpusets, needed = pilot_cpusets(services), 6
    else:
        cpusets, needed, hostnames, sysctl_keys = comparison_cpusets(
            services, args.attacker_k, args.campaign_manifest, seedemu_dummies(compose_text))

    if ncores < needed:
        sys.exit(
            f'FATAL: layout needs {needed} cores, host reports {ncores}.\n'
            + ('  Raise processors= in .wslconfig, or collapse CORE_INFRA\n'
               '  and CORE_SHARED onto one core and state it as a limitation.'
               if args.attacker_k is None else
               "  The campaign manifest's cpu_map names cpus this host does not have.")
        )

    lines = [
        '# Generated by make_cpuset_override_attack.py -- do not edit by hand.',
        '# Regenerated on every run; SEED never overwrites this file.',
        'services:',
    ]
    assignment = []

    for key, name in services:
        kind, core = cpusets[key]
        lines.append(f'  {key}:')
        lines.append(f'    cpuset: "{core}"')
        if key in hostnames:
            lines.append(f'    hostname: "{hostnames[key]}"')
        if key in sysctl_keys:
            lines.append('    sysctls:')
            lines += [f'      {name}: "{value}"' for name, value in CLIENT_SYSCTLS]
        if args.equix_lib_dir is not None and kind in ('server', 'legit', 'attacker'):
            lines.append('    volumes:')
            lines.append(f'      - "{os.path.abspath(args.equix_lib_dir)}:{EQUIX_LIB_MOUNT}:ro"')
        assignment.append((core, kind, name))

    (out_dir / 'docker-compose.override.yml').write_text('\n'.join(lines) + '\n')

    for core, kind, name in sorted(assignment):
        print(f'  core {core:4} {kind:9} {name}')
    print(f'[*] {len(services)} services pinned')
    by_kind = {}
    for core, kind, _name in assignment:
        by_kind.setdefault(kind, []).append(core)
    print(f'[*] adversary model: {", ".join(by_kind.get("attacker", []))} (attacker) vs '
          f'{", ".join(by_kind.get("server", []))} (defender) vs '
          f'{", ".join(by_kind.get("legit", []))} (legit)')
    print(f'[*] verify during the run: mpstat -P ALL 5 -- attacker cores busy, legit cores quiet')


if __name__ == '__main__':
    main()
