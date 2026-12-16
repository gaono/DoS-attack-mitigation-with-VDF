"""X1 (the 2026-10-28 pre-server fixes; the laptop rehearsal's RH-3): every client container of a
schema-7 (v11) render gets two namespaced sysctls, a wide ephemeral port range and TIME_WAIT reuse
for outgoing connections, so a defense-off baseline measures the server, not the attacker host's
port pool. They go into the compose override the driver writes and archives
(make_cpuset_override_attack.py): on every legit and attacker container, in every arm, defended
and defense-off, identically; on no server, router, route server or seedemu dummy service. A v10
override is byte-identical to the one the anchor commit 436e00c wrote.
"""

import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (HERE, PROJECT_ROOT / "tests" / "experiments", PROJECT_ROOT / "experiments" / "seed" / "lib"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import seed_arms  # noqa: E402
import test_c2_v11_tooling as c2  # noqa: E402
import test_seed_run_comparison as trc  # noqa: E402
from seed_comparison_root import CAMPAIGN_FIXTURE, make_home  # noqa: E402
from test_seed_run_comparison import rig  # noqa: E402,F401  (the driver's rig fixture)

SCRIPT = PROJECT_ROOT / "experiments" / "seed" / "topologies" / "make_cpuset_override_attack.py"
ANCHOR = "436e00c5849c3fc076f2b0c8dd9f50f8d77a13bd"     # the anchor before X1
REAL_COMPOSE = PROJECT_ROOT / "tests" / "experiments" / "seedemu_compose_20261014.yml"
SYSCTLS = {"net.ipv4.ip_local_port_range": "1024 65535", "net.ipv4.tcp_tw_reuse": "1"}
V11 = c2.V11


def v11_compose(campaign=V11, dummies=True):
    """A seedemu-shaped compose file of ``campaign``'s hosts: the base-image dummy services of the
    real 2026-10-14 render, the IX route server, then per AS its hosts and its router."""
    text = REAL_COMPOSE.read_text()
    start = text.index("services:\n") + len("services:\n")
    out = "services:\n" + (text[start:text.index("    hnode_150_vdf-server:\n")] if dummies else "")
    hosts = seed_arms.campaign_hosts(campaign)
    services = [("rs_ix_ix100", "as100rs-ix100-10.100.0.100")]
    by_asn = {}
    for spec in [hosts["server"], *hosts["legit"], *hosts["attacker"]]:
        by_asn.setdefault(spec["asn"], []).append(
            (f"hnode_{spec['asn']}_{spec['name']}", f"as{spec['asn']}h-{spec['name']}-{spec['ip']}"))
    for asn in sorted(by_asn):
        services += by_asn[asn] + [(f"brdnode_{asn}_router0", f"as{asn}brd-router0-10.{asn}.0.254")]
    return out + "".join(f"    {svc}:\n        build: ./{svc}\n        container_name: {name}\n"
                         for svc, name in services)


def blocks(override):
    """{service key: [its lines]} of an override file."""
    out, key = {}, None
    for line in override.splitlines():
        if line.startswith("  ") and not line.startswith("    ") and line.endswith(":"):
            key = line.strip()[:-1]
            out[key] = []
        elif key is not None:
            out[key].append(line)
    return out


def sysctls_of(lines):
    """The sysctls block of one service's override lines, as a dict (None without one)."""
    if "    sysctls:" not in lines:
        return None
    out = {}
    for line in lines[lines.index("    sysctls:") + 1:]:
        if not line.startswith("      ") or line.lstrip().startswith("- "):
            break
        name, _, value = line.strip().partition(": ")
        out[name] = json.loads(value)
    return out


def kinds_of(override_keys, campaign=V11):
    """{service key: server | legit | attacker | other} by the campaign's host names."""
    hosts = seed_arms.campaign_hosts(campaign)
    role = {hosts["server"]["name"]: "server"}
    role.update({h["name"]: r for r in ("legit", "attacker") for h in hosts[r]})
    out = {}
    for key in override_keys:
        name = key.split("_", 2)[2] if key.startswith("hnode_") else None
        out[key] = role.get(name, "other")
    return out


def generate(tmp_path, compose, manifest, k, *, lib=None, script=SCRIPT, ncores=28):
    out = tmp_path / "output"
    out.mkdir(parents=True, exist_ok=True)
    (out / "docker-compose.yml").write_text(compose)
    args = [sys.executable, str(script), str(out), str(ncores), "--attacker-k", str(k),
            "--campaign-manifest", str(manifest)]
    if lib is not None:
        args += ["--equix-lib-dir", str(lib)]
    r = subprocess.run(args, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return (out / "docker-compose.override.yml").read_text()


def fake_lib(tmp_path):
    lib = tmp_path / "lib"
    lib.mkdir(exist_ok=True)
    (lib / "libequix.so").write_bytes(b"\x7fELF")
    return lib


def assert_clients_only(override, campaign=V11):
    found = blocks(override)
    kinds = kinds_of(found, campaign)
    hosts = seed_arms.campaign_hosts(campaign)
    clients = {k for k, kind in kinds.items() if kind in ("legit", "attacker")}
    assert len(clients) == len(hosts["legit"]) + len(hosts["attacker"])
    for key, lines in found.items():
        want = SYSCTLS if key in clients else None
        assert sysctls_of(lines) == want, (key, lines)


# --- the generator on the v11 fixture ------------------------------------------------------------

@pytest.mark.parametrize("k", V11["workers"]["attacker_k_allowed"])
@pytest.mark.parametrize("equix", (False, True))
def test_every_v11_client_container_gets_both_sysctls_and_no_other_container_does(
        tmp_path, k, equix):
    override = generate(tmp_path, v11_compose(), c2.V11_PATH, k,
                        lib=fake_lib(tmp_path) if equix else None)
    assert_clients_only(override)
    # the rest of each block is kept: the cpuset, the v11 hostname, the Equi-X mount
    found = blocks(override)
    assert all(lines[0].startswith("    cpuset: ") for lines in found.values())
    assert ('      - "' in override) == equix


def test_the_sysctl_block_is_the_same_in_every_client_container(tmp_path):
    found = blocks(generate(tmp_path, v11_compose(), c2.V11_PATH, 2))
    kinds = kinds_of(found)
    texts = {"\n".join(l for l in lines if l.startswith("      net.") or l == "    sysctls:")
             for key, lines in found.items() if kinds[key] in ("legit", "attacker")}
    assert texts == {'    sysctls:\n      net.ipv4.ip_local_port_range: "1024 65535"\n'
                     '      net.ipv4.tcp_tw_reuse: "1"'}


# --- the real driver: every arm, defended and defense-off ----------------------------------------

DRIVER_CELLS = [("vdf", "on", "2"), ("vdf", "off", "2"), ("hashcash", "on", "2"),
                ("hashcash", "off", "1"), ("equix", "on", "2"), ("equix", "off", "1")]


@pytest.mark.parametrize("arm,defense,k", DRIVER_CELLS)
def test_the_driver_archives_a_v11_override_with_the_client_sysctls(rig, arm, defense, k):
    root, tmp_path, env = c2.v11_rig(rig)
    env.update(ARM=arm, DEFENSE=defense, ATTACKER_K=k, T_LEVEL="L0", EXPERIMENT="x1")
    if arm == "equix":
        env["HOME"] = str(make_home(tmp_path))
    r = trc.drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (entry,) = trc.read_index(root, "x1")["runs"]
    rd = root / entry["run_dir"]
    override = (rd / "docker-compose.override.yml").read_text()
    assert_clients_only(override)
    assert ("/opt/equix/lib:ro" in override) == (arm == "equix")


# --- v10 unchanged ---------------------------------------------------------------------------------

def anchor_script(tmp_path):
    """The generator as the anchor commit 436e00c had it, beside today's lib (it imports
    seed_arms from ../lib, which X1 does not change)."""
    seed = tmp_path / "anchor" / "experiments" / "seed"
    (seed / "topologies").mkdir(parents=True)
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                           f"{ANCHOR}:experiments/seed/topologies/make_cpuset_override_attack.py"],
                          check=True, capture_output=True).stdout
    (seed / "topologies" / SCRIPT.name).write_bytes(blob)
    (seed / "lib").symlink_to(PROJECT_ROOT / "experiments" / "seed" / "lib")
    return seed / "topologies" / SCRIPT.name


@pytest.mark.parametrize("compose_name", ("synthetic", "real"))
@pytest.mark.parametrize("k", (1, 2, 4))
@pytest.mark.parametrize("equix", (False, True))
def test_a_v10_override_is_byte_identical_to_the_anchors(tmp_path, compose_name, k, equix):
    import test_seed_cpuset_override as tco
    compose = tco.COMPOSE if compose_name == "synthetic" else REAL_COMPOSE.read_text()
    lib = fake_lib(tmp_path) if equix else None
    then = generate(tmp_path / "then", compose, CAMPAIGN_FIXTURE, k, lib=lib,
                    script=anchor_script(tmp_path), ncores=6)
    now = generate(tmp_path / "now", compose, CAMPAIGN_FIXTURE, k, lib=lib, ncores=6)
    assert now == then and "sysctls" not in now


def test_a_v11_like_schema_6_manifest_gets_no_sysctls(tmp_path):
    """The switch is schema 7 (the time-bounded campaign), not the manifest version: the suite's
    v11-like schema-6 scratch manifest (test_seed_campaign_manifest.v11_like) keeps the old
    override."""
    import test_seed_campaign_manifest as tcm
    data = json.loads(CAMPAIGN_FIXTURE.read_text())
    tcm.v11_like(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    campaign = seed_arms.load_campaign_manifest_file(str(path))
    assert (campaign["schema_version"], campaign["manifest_version"]) == (6, 11)
    override = generate(tmp_path, v11_compose(campaign, dummies=False), path, 2, ncores=24)
    assert "sysctls" not in override
