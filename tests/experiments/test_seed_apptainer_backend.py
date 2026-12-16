"""The Apptainer backend of the SEED comparison (the internal design notes): the software key
and definition file of a rendered Dockerfile, the node plan, the launch chain, the image tree
digest and the host records (experiments/seed/lib/apptainer_backend.py), the affinity sampler
(experiments/seed/tools/affinity_sampler.py), cgroup_monitor.py's --cgroup targets, and the
validator's pinning_method=affinity path. Nothing here starts a namespace, a scope or a
container: fake trees under tmp_path stand for /proc and /sys/fs/cgroup.
"""

import hashlib
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "lib"))
sys.path.insert(0, str(HERE))

import apptainer_backend as ab  # noqa: E402

SAMPLER = SEED_DIR / "tools" / "affinity_sampler.py"
MONITOR = SEED_DIR / "tools" / "cgroup_monitor.py"
DRIVER = SEED_DIR / "run_comparison_apptainer.sh"

# output/hnode_151_legit-1/Dockerfile and output/brdnode_150_router0/Dockerfile of a
# comparison render at seedemu 61acdf4c (2026-10-30)
HOST_DOCKERFILE = """\
FROM ad739b7b201eccafa592110d2bf214a7
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends python3-pip
RUN pip3 install --break-system-packages pycryptodome==3.22.0
COPY 082b96ec819c95ae773daebde675ef80 /start.sh
COPY d18858afc6bb66ec3a19d872077acfd2 /seedemu_sniffer
COPY 17ac2d812a99a91e7f747e1defb72a29 /seedemu_worker
RUN chmod +x /start.sh
RUN chmod +x /seedemu_sniffer
RUN chmod +x /seedemu_worker
COPY e01e36443f9f72c6204189260d0bd276 /ifinfo.txt
COPY d3d51fdf7f4bad30dc5db560a01ce629 /interface_setup
CMD ["/start.sh"]

"""
ROUTER_DOCKERFILE = """\
FROM 072d7840db6a44d06e5c5fd4d7ea8a7d
ARG DEBIAN_FRONTEND=noninteractive
RUN mkdir -p /usr/share/doc/bird2/examples/
RUN touch /usr/share/doc/bird2/examples/bird.conf
COPY 082b96ec819c95ae773daebde675ef80 /start.sh
COPY d18858afc6bb66ec3a19d872077acfd2 /seedemu_sniffer
COPY 17ac2d812a99a91e7f747e1defb72a29 /seedemu_worker
RUN chmod +x /start.sh
RUN chmod +x /seedemu_sniffer
RUN chmod +x /seedemu_worker
COPY 2b0ae038330eccd43095538618caee7d /etc/bird/bird.conf
COPY e01e36443f9f72c6204189260d0bd276 /ifinfo.txt
COPY d3d51fdf7f4bad30dc5db560a01ce629 /interface_setup
CMD ["/start.sh"]
"""
# the software keys of the images built on workstation-h100 (2026-10-30)
HOST_KEY = "3e39130ead126894f6f4e9b0b8761cfbb25c9a84fd516f6e2030bf1015e5c799"
ROUTER_KEY = "2c709ccf4ecf19dd2694b07e279a7dc851235f44c545cf641b3f74e987adb891"
BASES = {"ad739b7b201eccafa592110d2bf214a7": "handsonsecurity/seedemu-base:2.0",
         "072d7840db6a44d06e5c5fd4d7ea8a7d": "handsonsecurity/seedemu-router:2.0"}


# --- software keys and definition files -------------------------------------------------------

def test_the_software_key_is_the_dockerfile_up_to_its_first_copy():
    cut, files = ab.split_dockerfile(HOST_DOCKERFILE)
    assert cut.splitlines()[-1].startswith("RUN pip3 install")
    assert ab.software_key(cut) == HOST_KEY
    assert ab.software_key(ab.split_dockerfile(ROUTER_DOCKERFILE)[0]) == ROUTER_KEY
    assert [(f["dst"], f["chmod_x"]) for f in files] == [
        ("/start.sh", True), ("/seedemu_sniffer", True), ("/seedemu_worker", True),
        ("/ifinfo.txt", False), ("/interface_setup", False)]


def test_the_definition_file_keeps_the_base_image_and_every_run_line():
    text, base = ab.definition(ab.split_dockerfile(HOST_DOCKERFILE)[0], BASES)
    assert base == "handsonsecurity/seedemu-base:2.0"
    assert text.startswith("Bootstrap: docker\nFrom: handsonsecurity/seedemu-base:2.0\n")
    post = text.split("%post\n", 1)[1].splitlines()
    assert post == ["    set -e", "    export DEBIAN_FRONTEND=noninteractive",
                    "    /bin/sh -c 'apt-get update && apt-get install -y "
                    "--no-install-recommends python3-pip'",
                    "    /bin/sh -c 'pip3 install --break-system-packages pycryptodome==3.22.0'"]
    assert f"org.dos-vdf.seed.software_key {HOST_KEY}" in text


@pytest.mark.parametrize("line", ["RUN pip3 install x", "ENV A=1", "RUN chmod +x /missing"])
def test_a_line_after_the_first_copy_that_needs_a_build_is_refused(line):
    with pytest.raises(ab.BackendError):
        ab.split_dockerfile(HOST_DOCKERFILE.replace('CMD ["/start.sh"]', line))


def test_an_instruction_without_a_definition_equivalent_is_refused():
    cut = "FROM x\nWORKDIR /tmp\nRUN true\n"
    with pytest.raises(ab.BackendError):
        ab.definition(cut, {})


def test_image_defs_writes_one_definition_per_key(tmp_path):
    out, images = tmp_path / "output", tmp_path / "images"
    for service, text in (("hnode_151_legit-1", HOST_DOCKERFILE),
                          ("hnode_152_attacker-1", HOST_DOCKERFILE),
                          ("brdnode_150_router0", ROUTER_DOCKERFILE)):
        (out / service).mkdir(parents=True)
        (out / service / "Dockerfile").write_text(text)
    (out / "dummies").mkdir()
    for alias, image in BASES.items():
        (out / "dummies" / alias).write_text(f"FROM {image}\n")
    keys = ab.image_defs(str(out), str(images))
    assert sorted(keys) == sorted([HOST_KEY, ROUTER_KEY])
    assert keys[HOST_KEY]["services"] == ["hnode_151_legit-1", "hnode_152_attacker-1"]
    assert (images / ROUTER_KEY / "image.def").read_text().startswith(
        "Bootstrap: docker\nFrom: handsonsecurity/seedemu-router:2.0\n")
    (images / HOST_KEY / "image.def").write_text("changed\n")
    with pytest.raises(ab.BackendError):
        ab.image_defs(str(out), str(images))


# --- the node plan and the launch chain -------------------------------------------------------

def fake_image(images, key):
    d = images / key
    (d / "sandbox").mkdir(parents=True)
    (d / "image.json").write_text(json.dumps({
        "schema": ab.IMAGE_SCHEMA, "software_key": key, "sif_sha256": "a" * 64,
        "tree_sha256": "b" * 64, "versions": {"python": "3.12.3"}}))


def render(tmp_path, *, legit_cpus="2-3", override_extra=None, address="10.151.0.101"):
    out = tmp_path / "output"
    for service, text in (("hnode_151_legit-1", HOST_DOCKERFILE),
                          ("brdnode_151_router0", ROUTER_DOCKERFILE)):
        (out / service).mkdir(parents=True)
        (out / service / "Dockerfile").write_text(text)
        for line in text.splitlines():
            if line.startswith("COPY "):
                (out / service / line.split()[1]).write_text("#!/bin/bash\n")
                os.chmod(out / service / line.split()[1], 0o664)
    images = tmp_path / "images"
    fake_image(images, HOST_KEY)
    fake_image(images, ROUTER_KEY)
    net = {"driver_opts": {"com.docker.network.driver.mtu": 1500},
           "ipam": {"config": [{"subnet": "10.151.0.0/24"}]}}
    ix = {"driver_opts": {"com.docker.network.driver.mtu": 1500},
          "ipam": {"config": [{"subnet": "10.100.0.0/24"}]}}
    compose = {"services": {
        "ad739b7b201eccafa592110d2bf214a7": {"image": "x"},
        "hnode_151_legit-1": {
            "container_name": "as151h-legit-1-10.151.0.101",
            "networks": {"net_151_net0": {"ipv4_address": address}},
            "volumes": [{"type": "bind", "source": "/dev/null", "target": "/vdf/data/master.key",
                         "read_only": True},
                        {"type": "bind", "source": "/repo", "target": "/vdf", "read_only": False}],
            "environment": ["CONTAINER_NAME=as151h-legit-1-10.151.0.101"]},
        "brdnode_151_router0": {
            "container_name": "as151brd-router0-10.151.0.254",
            "networks": {"net_151_net0": {"ipv4_address": "10.151.0.254"},
                         "net_ix_ix100": {"ipv4_address": "10.100.0.151"}}}},
        "networks": {"net_151_net0": net, "net_ix_ix100": ix}}
    legit = {"cpuset": legit_cpus, "hostname": "legit-1",
             "sysctls": {"net.ipv4.tcp_tw_reuse": "1"}}
    legit.update(override_extra or {})
    override = {"services": {"hnode_151_legit-1": legit, "brdnode_151_router0": {"cpuset": "1"}}}
    return dict(compose=compose, override=override, output_dir=str(out),
                images_dir=str(images), project_dir="/repo", run_dir=str(tmp_path / "run"),
                state_dir=str(tmp_path / "state"), unit_prefix="seed-R-",
                harness_cpus="64-127", apptainer="/usr/local/bin/apptainer",
                hostname_source=lambda: "0123456789ab")


def node(plan, service):
    return next(n for n in plan["nodes"] if n["service"] == service)


def test_the_plan_follows_the_compose_file_and_the_override(tmp_path):
    plan = ab.build_plan(**render(tmp_path))
    assert plan["networks"] == {
        "net_151_net0": {"bridge": "sb0", "subnet": "10.151.0.0/24", "mtu": 1500},
        "net_ix_ix100": {"bridge": "sb1", "subnet": "10.100.0.0/24", "mtu": 1500}}
    legit, router = node(plan, "hnode_151_legit-1"), node(plan, "brdnode_151_router0")
    assert [n["service"] for n in plan["nodes"]] == ["hnode_151_legit-1", "brdnode_151_router0"]
    assert (legit["cpus"], legit["hostname"], legit["hostname_source"]) == (
        "2-3", "legit-1", "override")
    assert (router["hostname"], router["hostname_source"]) == ("0123456789ab",
                                                               "random-like-docker")
    assert [tuple(s) for s in legit["sysctls"]] == [("net.ipv4.tcp_tw_reuse", "1")]
    assert [(i["name"], i["address"], i["prefixlen"], i["bridge"]) for i in router["interfaces"]] \
        == [("eth0", "10.151.0.254", 24, "sb0"), ("eth1", "10.100.0.151", 24, "sb1")]
    # M6 (P-2): the clients' /dev/null master key is an empty regular file
    assert [plan["empty_file"], "/vdf/data/master.key", "ro"] in legit["binds"]
    assert legit["image"]["software_key"] == HOST_KEY
    assert router["image"]["software_key"] == ROUTER_KEY
    modes = {f["dst"]: f["mode"] for f in legit["files"]}
    assert modes == {"/start.sh": "0775", "/seedemu_sniffer": "0775", "/seedemu_worker": "0775",
                     "/ifinfo.txt": "0664", "/interface_setup": "0664"}
    assert legit["unit"] == "seed-R-hnode_151_legit-1"


@pytest.mark.parametrize("kw", [{"legit_cpus": ""}, {"address": "10.152.0.101"}])
def test_a_service_the_plan_cannot_place_is_refused(tmp_path, kw):
    with pytest.raises(ab.BackendError):
        ab.build_plan(**render(tmp_path, **kw))


def test_a_service_without_a_built_image_is_refused(tmp_path):
    args = render(tmp_path)
    os.remove(os.path.join(args["images_dir"], ROUTER_KEY, "image.json"))
    with pytest.raises(ab.BackendError, match="no built image"):
        ab.build_plan(**args)


def test_the_launch_chain(tmp_path):
    plan = ab.build_plan(**render(tmp_path, override_extra={
        "volumes": ["/eq/lib:/opt/equix/lib:ro"]}))
    argv = ab.launch_argv(plan, node(plan, "hnode_151_legit-1"), 4242)
    sep = argv.index("--")
    assert argv[:sep] == ["systemd-run", "--user", "--scope",
                          "--unit=seed-R-hnode_151_legit-1", "--collect", "-p", "CPUWeight=100",
                          "-p", "TimeoutStopSec=30"]
    rest = argv[sep + 1:]
    assert rest[:15] == ["taskset", "-c", "2-3", "numactl", "--membind=0", "nsenter",
                         "--target=4242", "--user", "--net", "--uts", "--preserve-credentials",
                         "--", "env", "-i", f"PATH={ab.NODE_PATH}"]
    app = rest.index("/usr/local/bin/apptainer")
    assert rest[app:app + 13] == ["/usr/local/bin/apptainer", "exec", "--contain", "--pid",
                                  "--ipc", "--cleanenv", "--no-home", "--pwd", "/", "--env",
                                  "CONTAINER_NAME=as151h-legit-1-10.151.0.101", "--env",
                                  "HOSTNAME=legit-1"]
    assert rest[-5:] == [node(plan, "hnode_151_legit-1")["image"]["sandbox"], "setarch",
                         "x86_64", "-R", "/start.sh"]
    binds = [rest[i + 1] for i, a in enumerate(rest) if a == "--bind"]
    # parents first: /vdf before the master key inside it
    assert binds.index("/repo:/vdf:rw") < binds.index(
        f"{plan['empty_file']}:/vdf/data/master.key:ro")
    assert "/eq/lib:/opt/equix/lib:ro" in binds
    assert binds[-1] == f"{node(plan, 'hnode_151_legit-1')['run_dir']}:/run:rw"


def test_the_fabric_runs_in_its_own_user_and_network_namespace(tmp_path):
    plan = ab.build_plan(**render(tmp_path))
    argv = ab.fabric_argv(plan, "/p/plan.json")
    assert argv[argv.index("--") + 1:argv.index("--") + 12] == [
        "taskset", "-c", "64-127", "unshare", "--user", "--map-root-user", "--net", "--mount",
        "--fork", "--", sys.executable]
    assert argv[-5:] == ["fabric", "--plan", "/p/plan.json", "--state", plan["fabric"]["state"]]


def test_manifest_lines_name_the_scope_and_the_image(tmp_path):
    plan = ab.build_plan(**render(tmp_path))
    lines = dict(ab.manifest_lines(plan))
    assert lines["container.as151h-legit-1-10.151.0.101.id"] == \
        "seed-R-hnode_151_legit-1.scope"
    assert lines["container.as151h-legit-1-10.151.0.101.image"] == "sha256:" + "a" * 64
    assert lines["image.as151h-legit-1-10.151.0.101.software_key"] == HOST_KEY
    assert lines["execution_runtime"] == "apptainer"


# --- the fakeroot fabric (decision 2 of the internal design notes; P-3) ---

OWN_MAP = {"uid": [[0, 1020, 1], [1, 1100000, 65536]], "gid": [[0, 1020, 1], [1, 1100000, 65536]]}
GOOD_UID_MAP = "         0       1020          1\n         1    1100000      65536\n"


def fabric_image_dir(root):
    """A fabric image directory as fabric-sandbox leaves it: image.sif, sandbox/ and the
    record with the sandbox's tree digest."""
    d = root / "fabric"
    (d / "sandbox" / "usr" / "bin").mkdir(parents=True)
    (d / "sandbox" / "usr" / "bin" / "ip").write_text("#!/bin/sh\n")
    (d / "image.sif").write_bytes(b"sif")
    (d / "fabric-sandbox.json").write_text(json.dumps({
        "schema": ab.FABRIC_SANDBOX_SCHEMA, "sif_sha256": hashlib.sha256(b"sif").hexdigest(),
        "tree_sha256": ab.tree_digest(str(d / "sandbox"))}))
    return d


def fakeroot_render(tmp_path, idmap=None, **kw):
    image = fabric_image_dir(tmp_path)
    idmap = json.loads(json.dumps(idmap or OWN_MAP))
    return {**render(tmp_path, **kw), "fabric_method": "fakeroot", "fabric_image": str(image),
            "idmap_source": lambda: idmap}


def test_the_default_plan_names_no_fabric_method_and_records_nothing_new(tmp_path):
    plan = ab.build_plan(**render(tmp_path))
    assert set(plan["fabric"]) == {"unit", "state", "log"}
    assert not any(key.startswith("fabric_") for key, _ in ab.manifest_lines(plan))


def test_the_fakeroot_fabric_runs_the_fabric_function_in_the_fabric_image(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    argv = ab.fabric_argv(plan, "/p/plan.json")
    backend = os.path.abspath(ab.__file__)
    lib = os.path.dirname(backend)
    state = plan["state_dir"]
    assert argv[:argv.index("--")] == [
        "systemd-run", "--user", "--scope", "--unit=seed-R-fabric", "--collect",
        "-p", "TimeoutStopSec=30"]
    tmp = os.path.join(state, "apptainer-tmp")
    assert argv[argv.index("--") + 1:] == [
        "taskset", "-c", "64-127", "env", f"APPTAINER_TMPDIR={tmp}", f"SINGULARITY_TMPDIR={tmp}",
        "/usr/local/bin/apptainer", "exec", "--fakeroot", "--net",
        "--network", "none", "--contain", "--no-home", "--cleanenv",
        "--bind", f"{lib}:{lib}:ro", "--bind", "/p/plan.json:/p/plan.json:ro",
        "--bind", f"{state}:{state}:rw", str(tmp_path / "fabric" / "sandbox"),
        "python3", backend, "fabric", "--plan", "/p/plan.json", "--state", plan["fabric"]["state"]]
    assert plan["fabric"]["image_sha256"] == hashlib.sha256(b"sif").hexdigest()
    assert plan["fabric"]["tmp"] == tmp
    assert plan["fabric"]["idmap"] == OWN_MAP
    # the node chain is the default's
    default = ab.build_plan(**render(tmp_path / "d"))
    n, d = node(plan, "hnode_151_legit-1"), node(default, "hnode_151_legit-1")
    strip = lambda argv: [a.replace(str(tmp_path / "d"), str(tmp_path)) for a in argv]
    assert ab.launch_argv(plan, n, 4242) == strip(ab.launch_argv(default, d, 4242))


def test_the_fakeroot_fabric_is_recorded_in_the_manifest_lines(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    lines = dict(ab.manifest_lines(plan))
    assert lines["fabric_method"] == "fakeroot"
    assert lines["fabric_image"] == str(tmp_path / "fabric")
    assert lines["fabric_image_sha256"] == hashlib.sha256(b"sif").hexdigest()
    assert lines["fabric_tree_sha256"] == plan["fabric"]["tree_sha256"]
    assert lines["fabric_uid_map"] == lines["fabric_gid_map"] == "0 1020 1;1 1100000 65536"


def _keys_twice(path):
    """The validator's rule (validate_seed_run.duplicate_keys): keys on more than one line."""
    keys = [line.partition("=")[0] for line in path.read_text().splitlines() if "=" in line]
    return sorted({k for k in keys if keys.count(k) > 1})


@pytest.mark.parametrize("before,fabric_lines,twice", [
    # manifest v13: the render has written the pin; the plan's identical line is not repeated
    ("arm=vdf\nfabric_method=fakeroot\n", ["fabric_method=fakeroot"], []),
    # before v13 the render writes no pin: the plan's line is the record
    ("arm=vdf\n", ["fabric_method=fakeroot"], []),
    # the render's pin and the plan disagree: both values stay and the run is VOID for it
    ("arm=vdf\nfabric_method=unshare\n", ["fabric_method=unshare", "fabric_method=fakeroot"],
     ["fabric_method"]),
])
def test_manifest_lines_do_not_repeat_the_fabric_method_the_render_recorded(
        tmp_path, capsys, before, fabric_lines, twice):
    """Smoke job 660 (2026-11-12): under manifest v13 fabric_method was written by the render
    (the pin) and again by manifest-lines, and every run was VOID MANIFEST_DUPLICATE_KEY."""
    plan_file, manifest = tmp_path / "plan.json", tmp_path / "run_manifest.txt"
    plan_file.write_text(json.dumps(ab.build_plan(**fakeroot_render(tmp_path))))
    manifest.write_text(before)
    assert ab.main(["manifest-lines", "--plan", str(plan_file), "--recorded", str(manifest)]) == 0
    printed = capsys.readouterr().out
    manifest.write_text(before + printed)
    lines = manifest.read_text().splitlines()
    assert [line for line in lines if line.startswith("fabric_method=")] == fabric_lines
    assert _keys_twice(manifest) == twice
    # only the pinned key is left out: every other fabric line is still the plan's
    assert sum(line.startswith("fabric_tree_sha256=") for line in lines) == 1
    assert "execution_runtime=apptainer" in lines


def test_only_a_render_pinned_key_is_ever_left_out_of_the_manifest_lines(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    full = ab.manifest_lines(plan)
    manifest = tmp_path / "run_manifest.txt"
    manifest.write_text("".join(f"{k}={v}\n" for k, v in full))    # every line already there
    assert ab.recorded_pins(str(manifest)) == {("fabric_method", "fakeroot")}
    assert ab.manifest_lines(plan, None, ab.recorded_pins(str(manifest))) == \
        [pair for pair in full if pair[0] != "fabric_method"]
    assert ab.manifest_lines(plan, None, ()) == full


def test_no_aa_exec_anywhere_in_the_backend_or_the_driver():
    for path in (SEED_DIR / "lib" / "apptainer_backend.py", DRIVER):
        assert "aa-exec" not in path.read_text()


@pytest.mark.parametrize("kw, says", [
    ({"fabric_method": "aa-exec"}, "is not one of"),
    ({"fabric_method": "fakeroot", "fabric_image": None}, "needs its fabric image"),
    ({"fabric_method": "fakeroot", "fabric_image": "/nonexistent/fabric.sif"},
     "needs its fabric image"),
    ({"fabric_method": "unshare", "fabric_image": "/x/fabric.sif"}, "fakeroot fabric only"),
    ({"isolation_mode": "slurm"}, "isolation mode 'slurm' is not one of")])
def test_a_bad_fabric_choice_is_refused_never_replaced(tmp_path, kw, says):
    with pytest.raises(ab.BackendError, match=says):
        ab.build_plan(**render(tmp_path), **kw)


def test_the_subordinate_range_is_the_users_one_entry(tmp_path):
    f = tmp_path / "subuid"
    f.write_text("# comment\nother:100000:65536\ncampaign-user:1100000:65536\n")
    assert ab.subid_range(str(f), "campaign-user", 1020) == (1100000, 65536)
    f.write_text("1020:200000:1000\n")                      # by numeric id
    assert ab.subid_range(str(f), "campaign-user", 1020) == (200000, 1000)
    g = tmp_path / "subgid"
    f.write_text("campaign-user:1100000:65536\n")
    g.write_text("campaign-user:2000000:65536\n")
    assert ab.fakeroot_idmap(1020, 1021, "campaign-user", str(f), str(g)) == {
        "uid": [[0, 1020, 1], [1, 1100000, 65536]], "gid": [[0, 1021, 1], [1, 2000000, 65536]]}


@pytest.mark.parametrize("text, says", [
    ("", "exactly one entry"), ("other:1:2\n", "exactly one entry"),
    ("campaign-user:1:2\ncampaign-user:5:6\n", "exactly one entry"),
    ("campaign-user:x:2\n", "malformed"), ("campaign-user:1:0\n", "malformed"), ("campaign-user:1\n", "malformed")])
def test_a_missing_double_or_malformed_subordinate_entry_is_refused(tmp_path, text, says):
    f = tmp_path / "subuid"
    f.write_text(text)
    with pytest.raises(ab.BackendError, match=says):
        ab.subid_range(str(f), "campaign-user", 1020)
    with pytest.raises(ab.BackendError, match="cannot read"):
        ab.subid_range(str(tmp_path / "absent"), "campaign-user", 1020)


def fake_fabric_proc(root, pid, uid_map=GOOD_UID_MAP, gid_map=GOOD_UID_MAP, uid=1020, gid=1020):
    d = root / "proc" / str(pid)
    d.mkdir(parents=True)
    (d / "uid_map").write_text(uid_map)
    (d / "gid_map").write_text(gid_map)
    (d / "status").write_text(f"Name:\tpython3\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                              f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n")
    return str(root / "proc")


def test_the_fakeroot_namespace_with_the_users_exact_maps_passes(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    assert ab.fabric_namespace_problems(plan, 4242, fake_fabric_proc(tmp_path, 4242)) == []


@pytest.mark.parametrize("kw, says", [
    ({"uid_map": "0 1020 1\n"}, "uid_map"),                              # the old one-uid map
    ({"uid_map": "0 1020 1\n1 1279649 65536\n"}, "uid_map"),            # another range
    ({"uid_map": GOOD_UID_MAP + "65537 5000000 10\n"}, "uid_map"),       # an extra line
    ({"gid_map": "0 1020 1\n1 1100000 65535\n"}, "gid_map"),
    ({"uid_map": "garbage\n"}, "uid_map"),
    ({"uid": 1100000}, "runs with Uid"),                                  # namespace uid 1
    ({"gid": 1279650}, "runs with Gid")])
def test_a_fakeroot_namespace_with_another_map_or_identity_fails(tmp_path, kw, says):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    problems = ab.fabric_namespace_problems(plan, 4242, fake_fabric_proc(tmp_path, 4242, **kw))
    assert problems and any(says in p for p in problems), problems


def test_an_unreadable_fabric_process_fails_the_namespace_check(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    problems = ab.fabric_namespace_problems(plan, 4242, str(tmp_path / "proc"))
    assert len(problems) == 4


def test_the_ownership_check_flags_every_entry_of_a_subordinate_id(tmp_path):
    uid, gid = os.getuid(), os.getgid()
    plan = ab.build_plan(**fakeroot_render(tmp_path, idmap={
        "uid": [[0, uid, 1], [1, uid + 1_000_000, 65536]],
        "gid": [[0, gid, 1], [1, gid + 1_000_000, 65536]]}))
    state = pathlib.Path(plan["state_dir"])
    (state / "run" / "hnode_151_legit-1").mkdir(parents=True)
    (state / "run" / "hnode_151_legit-1" / "pid").write_text("1\n")
    plan_file = tmp_path / "plan.json"
    plan_file.write_text("{}")
    assert ab.fabric_ownership_problems(plan, str(plan_file)) == []
    # the same tree when the user's own ids lie in the subordinate range: every entry is flagged
    plan["fabric"]["idmap"]["uid"][1] = [1, uid, 1]
    problems = ab.fabric_ownership_problems(plan, str(plan_file))
    assert len(problems) == 5 and all("a subordinate id" in p for p in problems), problems
    plan["fabric"]["idmap"]["uid"][1] = [1, uid + 1_000_000, 65536]
    plan["fabric"]["idmap"]["gid"][1] = [1, gid, 1]
    assert len(ab.fabric_ownership_problems(plan, str(plan_file))) == 5
    os.remove(plan_file)
    assert any("No such file" in p for p in ab.fabric_ownership_problems(plan, str(plan_file)))


def test_a_fabric_image_without_its_sandbox_or_with_another_tree_is_refused(tmp_path):
    d, args = fabric_image_dir(tmp_path), render(tmp_path)
    (d / "sandbox" / "usr" / "bin" / "ip").write_text("changed\n")
    with pytest.raises(ab.BackendError, match="tree digest"):
        ab.build_plan(**args, fabric_method="fakeroot", fabric_image=str(d),
                      idmap_source=lambda: OWN_MAP)
    os.remove(d / "fabric-sandbox.json")
    with pytest.raises(ab.BackendError, match="no fabric sandbox record"):
        ab.build_plan(**args, fabric_method="fakeroot", fabric_image=str(d),
                      idmap_source=lambda: OWN_MAP)
    with pytest.raises(ab.BackendError, match="needs its fabric image directory"):
        ab.build_plan(**args, fabric_method="fakeroot",
                      fabric_image=str(d / "image.sif"), idmap_source=lambda: OWN_MAP)


def test_the_runs_tmp_directory_is_removed_and_a_left_one_fails_the_ownership_check(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    tmp = pathlib.Path(plan["fabric"]["tmp"])
    (tmp / "rootfs-123" / "etc").mkdir(parents=True)
    (tmp_path / "plan.json").write_text("{}")
    assert any("Apptainer tmp directory remains" in p
               for p in ab.fabric_ownership_problems(plan, str(tmp_path / "plan.json")))
    assert ab.cleanup_fabric_tmp(plan) == [] and not tmp.exists()
    assert ab.fabric_ownership_problems(plan, str(tmp_path / "plan.json")) == []
    assert ab.cleanup_fabric_tmp(plan) == []          # nothing to do


def test_stale_rootfs_lists_only_the_users_rootfs_directories(tmp_path):
    (tmp_path / "rootfs-1").mkdir()
    (tmp_path / "rootfs-2").write_text("")
    (tmp_path / "other").mkdir()
    assert ab.stale_rootfs([str(tmp_path), str(tmp_path / "absent")]) == sorted(
        [str(tmp_path / "rootfs-1"), str(tmp_path / "rootfs-2")])
    assert ab.stale_rootfs([str(tmp_path)], uid=os.getuid() + 1) == []
    assert ab.main(["stale-rootfs", "--dirs", str(tmp_path)]) == 1
    assert ab.main(["stale-rootfs", "--dirs", str(tmp_path / "other")]) == 0


def test_the_ownership_check_needs_the_state_directory(tmp_path):
    plan = ab.build_plan(**fakeroot_render(tmp_path))
    (tmp_path / "plan.json").write_text("{}")
    assert ab.fabric_ownership_problems(plan, str(tmp_path / "plan.json")) == [
        f"{plan['state_dir']}: the state directory is missing"]


def test_fabric_ownership_refuses_a_default_plan(tmp_path):
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(ab.build_plan(**render(tmp_path))))
    assert ab.main(["fabric-ownership", "--plan", str(plan_file)]) == 1


# --- the slurm-step isolation mode (plan §9; owner, 2026-11-03) -----------------------------------

class FakeSlurm:
    """squeue --steps, scancel and scontrol for Placement and isolation_lines: steps by name,
    each cancelled at once."""

    def __init__(self, job="495", steps=None):
        self.job, self.steps, self.calls = job, dict(steps or {}), []

    def __call__(self, argv, **_kw):
        self.calls.append(argv)
        out = ""
        if argv[:2] == ["squeue", "--steps"]:
            out = "".join(f"{sid}|{name}\n" for name, sid in self.steps.items())
        elif argv[0] == "scancel":
            self.steps = {n: s for n, s in self.steps.items() if s != argv[-1]}
        elif argv[:3] == ["scontrol", "-d", "show"]:
            out = ("   AllocTRES=cpu=64,mem=200G,node=1,billing=64\n"
                   "     Nodes=cluster-l40 CPU_IDs=0-63 Mem=204800 GRES=\n   OverSubscribe=OK\n")
        elif argv[:3] == ["scontrol", "show", "config"]:
            out = "KillWait                = 30 sec\n"
        elif argv[-1] in ("--version", "version"):
            out = "tool 1.0\n"
        return subprocess.CompletedProcess(argv, 0, out, "")


def fake_job_cgroup(root, job="495", steps=(("1", "task_special"),)):
    """/proc/self/cgroup of the driver's step 0 and a cgroup tree with the given step leaves."""
    rel = f"/system.slice/cluster-l40_slurmstepd.scope/job_{job}"
    for sid, leaf in steps:
        d = root / "cg" / rel.lstrip("/") / f"step_{sid}" / "user" / leaf
        d.mkdir(parents=True)
        (d / "cgroup.procs").write_text("4242\n")
        # cgroup v2: with the cpu controller on at the leaf, every non-root ancestor has both
        # files (R1R-12 reads them; the root has none)
        up = d.parent
        while up != root / "cg":
            (up / "cpu.weight").write_text("100\n")
            (up / "cpu.max").write_text("max 100000\n")
            up = up.parent
    me = root / "self.cgroup"
    me.write_text(f"0::{rel}/step_0/user/task_special\n")
    return str(root / "cg"), str(me), rel


def test_the_default_plan_names_no_isolation_mode(tmp_path):
    assert "isolation_mode" not in ab.build_plan(**render(tmp_path))


def test_slurm_step_only_changes_the_prefix_of_the_launch_chain(tmp_path):
    default = ab.build_plan(**render(tmp_path / "d"))
    plan = ab.build_plan(**render(tmp_path / "s"), isolation_mode="slurm-step")
    assert plan["isolation_mode"] == "slurm-step"
    n, d = node(plan, "hnode_151_legit-1"), node(default, "hnode_151_legit-1")
    step, scope = ab.launch_argv(plan, n, 4242), ab.launch_argv(default, d, 4242)
    assert step[:step.index("--") + 1] == [
        "srun", "--overlap", "--mpi=none", "--nodes=1", "--ntasks=1", "--cpus-per-task=1",
        "--cpu-bind=none", "--input=none", "--job-name=seed-R-hnode_151_legit-1", "--"]
    same = lambda argv: [a.replace(str(tmp_path / "s"), "X").replace(str(tmp_path / "d"), "X")
                         for a in argv[argv.index("--") + 1:]]
    assert same(step) == same(scope)
    fab = ab.fabric_argv(plan, "/p/plan.json")
    assert fab[:fab.index("--") + 1][-2:] == ["--job-name=seed-R-fabric", "--"]
    assert same(fab) == same(ab.fabric_argv(default, "/p/plan.json"))
    assert "systemd-run" not in step + fab


def test_the_step_cgroup_is_the_steps_one_task_leaf_with_processes(tmp_path):
    cg, me, rel = fake_job_cgroup(tmp_path, steps=(("1", "task_special"), ("2", "task_0")))
    assert ab.job_cgroup(me) == rel
    assert ab.step_cgroup(rel, "495.1", cg) == f"{rel}/step_1/user/task_special"
    assert ab.step_cgroup(rel, "495.2", cg) == f"{rel}/step_2/user/task_0"
    assert ab.step_cgroup(rel, "495.3", cg) is None
    (pathlib.Path(cg) / rel.lstrip("/") / "step_1" / "user" / "task_0").mkdir()
    (pathlib.Path(cg) / rel.lstrip("/") / "step_1" / "user" / "task_0" / "cgroup.procs").write_text("1\n")
    with pytest.raises(ab.BackendError, match="2 task cgroups"):
        ab.step_cgroup(rel, "495.1", cg)
    (tmp_path / "bad.cgroup").write_text("0::/user.slice/user-1020.slice\n")
    with pytest.raises(ab.BackendError, match="not inside a Slurm job"):
        ab.job_cgroup(str(tmp_path / "bad.cgroup"))


def test_placement_finds_and_stops_the_runs_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("SLURM_JOB_ID", "495")
    plan = ab.build_plan(**render(tmp_path), isolation_mode="slurm-step")
    cg, me, rel = fake_job_cgroup(tmp_path)
    slurm = FakeSlurm(steps={"seed-R-hnode_151_legit-1": "495.1", "seed-R-fabric": "495.3",
                             "other-step": "495.9"})
    where = ab.Placement(plan, runner=slurm, cgroup_fs=cg, proc_self_cgroup=me)
    assert sorted(where.existing()) == ["seed-R-fabric", "seed-R-hnode_151_legit-1"]
    assert where.locate("seed-R-hnode_151_legit-1") == (f"{rel}/step_1/user/task_special", "495.1")
    assert where.locate("seed-R-brdnode_151_router0") == (None, None)
    assert where.locate("seed-R-fabric") == (None, None)      # no leaf with processes yet
    assert where.stop(5, sleep=lambda _s: None) == []
    cancelled = [c[-1] for c in slurm.calls if c[0] == "scancel"]
    assert cancelled == ["495.1", "495.3"]                    # nodes first, then the fabric
    assert slurm.steps == {"other-step": "495.9"}             # never another step


def test_slurm_step_needs_the_allocation(tmp_path, monkeypatch):
    monkeypatch.delenv("SLURM_JOB_ID", raising=False)
    plan = ab.build_plan(**render(tmp_path), isolation_mode="slurm-step")
    with pytest.raises(ab.BackendError, match="SLURM_JOB_ID is not set"):
        ab.Placement(plan)


def test_slurm_step_manifest_lines_name_the_step(tmp_path):
    plan = ab.build_plan(**render(tmp_path), isolation_mode="slurm-step")
    state = {"steps": {"as151h-legit-1-10.151.0.101": "495.1",
                       "as151brd-router0-10.151.0.254": "495.2"}}
    lines = dict(ab.manifest_lines(plan, state))
    assert lines["container.as151h-legit-1-10.151.0.101.id"] == \
        "seed-R-hnode_151_legit-1@slurm-step-495.1"


def l40_sys(root):
    """An cluster-l40-shaped sysfs: 128 cpus, siblings c and c+64, NUMA 0 = 0-31,64-95."""
    for c in range(128):
        core = c % 64
        d = root / "devices" / "system" / "cpu" / f"cpu{c}"
        (d / "topology").mkdir(parents=True)
        (d / "topology" / "thread_siblings_list").write_text(f"{core},{core + 64}\n")
        (d / "topology" / "core_id").write_text(f"{core}\n")
        (d / "topology" / "physical_package_id").write_text(f"{0 if core < 32 else 1}\n")
        (d / f"node{0 if core < 32 else 1}").mkdir()
    return str(root)


ALLOC_494 = ab.parse_cpu_list("0-31,64-95")


@pytest.mark.parametrize("map_cpus, allowed, says", [
    ("1-12", ALLOC_494, None),                                     # v12's map
    ("0-3", ALLOC_494, "cpu 0 is left to the system"),
    ("1,65", ALLOC_494, "not the primary thread"),
    ("5,40", ALLOC_494 + [40, 104], "NUMA node 1"),
    ("1-4", ab.parse_cpu_list("0-3,64-67"), "outside the allocation"),
    ("2", [2], "are not allocated")])
def test_check_allocation_enforces_primary_threads_of_numa_0(tmp_path, map_cpus, allowed, says):
    problems = ab.check_allocation(ab.parse_cpu_list(map_cpus), allowed, l40_sys(tmp_path))
    assert (problems == []) if says is None else any(says in p for p in problems), problems


def test_free_space_takes_three_times_the_largest_run_directory(tmp_path):
    run = tmp_path / "exp" / "stateless" / "R1"
    run.mkdir(parents=True)
    (run / "run_manifest.txt").write_text("x=1\n")
    (run / "big.bin").write_bytes(b"\0" * (2 << 20))
    free, threshold, problems = ab.free_space([str(tmp_path)], 1, str(tmp_path / "exp"))
    assert threshold == pytest.approx(6.0, rel=0.01) and problems == []
    _free, _t, problems = ab.free_space([str(tmp_path)], 10 ** 12)
    assert problems and "MiB free <" in problems[0]


def test_cotenancy_records_other_jobs_and_users(tmp_path):
    proc = tmp_path / "proc"
    for pid, uid in (("1", 0), ("2", os.getuid()), ("3", 999)):
        (proc / pid).mkdir(parents=True)
        (proc / pid / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")

    def runner(argv, **_kw):
        out = ("495|campaign-user|64|N/A|RUNNING\n500|someone|8|gres/gpu:1|RUNNING\n"
               if argv[0] == "squeue" else "   CPUAlloc=72 CPULoad=0.01 AllocMem=1 State=MIXED\n"
               "   AllocTRES=cpu=72,mem=216G,gres/gpu=1\n")
        return subprocess.CompletedProcess(argv, 0, out, "")
    doc = ab.cotenancy(job="495", node="cluster-l40", proc_root=str(proc), runner=runner,
                       now="T")
    assert doc["other_jobs"] == ["500"] and doc["node_fields"]["CPUAlloc"] == "72"
    assert doc["other_user_processes"] == 2 and doc["other_users"] == {"0": 1, "999": 1}


class ExclusiveSlurm(FakeSlurm):
    """FakeSlurm of an --exclusive job (OverSubscribe=NO)."""

    def __call__(self, argv, **kw):
        done = super().__call__(argv, **kw)
        done.stdout = done.stdout.replace("OverSubscribe=OK", "OverSubscribe=NO")
        return done


def test_r1r_2_one_signature_at_every_k_of_the_manifest(tmp_path, monkeypatch):
    """Fix round 2 (R1R-2): the live manifest's map differs at k = 1, 2, 4, and the signature
    (its layout: the map at every k) does not; a real policy difference still changes it."""
    import campaign_runner as cr
    campaign = json.loads((PROJECT_ROOT / "experiments" / "seed" /
                           "campaign_manifest.json").read_text())
    layout = cr.all_map_cpus(campaign)
    maps = {k: cr.map_cpus_at(campaign, k) for k in (1, 2, 4)}
    assert len({frozenset(m) for m in maps.values()}) == 3
    cg, me, _rel = fake_job_cgroup(tmp_path)
    plan = ab.build_plan(**fakeroot_render(tmp_path), isolation_mode="slurm-step")
    state = {"steps": {"as151h-legit-1-10.151.0.101": "495.1"}, "fabric_step": "495.3"}
    sys_root = l40_sys(tmp_path / "sys")
    monkeypatch.setenv("SLURM_JOB_ID", "495")

    def lines(k, runner=FakeSlurm, layout_cpus=layout):
        return dict(ab.isolation_lines(plan, ALLOC_494, maps[k], state, sys_root=sys_root,
                                       runner=runner("495"), cgroup_fs=cg, proc_self_cgroup=me,
                                       layout_cpus=layout_cpus))
    signatures = {k: lines(k)["isolation_signature"] for k in maps}
    assert len(set(signatures.values())) == 1, signatures
    assert [e["cpu"] for e in json.loads(lines(1)["isolation.cpu_layout"])] == sorted(layout)
    assert lines(1, ExclusiveSlurm)["isolation_signature"] != signatures[1]
    with pytest.raises(ab.BackendError, match="not cpus of the map at any k"):
        lines(4, layout_cpus=maps[1])


def test_isolation_lines_and_a_signature_free_of_ids(tmp_path, monkeypatch):
    cg, me, rel = fake_job_cgroup(tmp_path)
    plan = ab.build_plan(**fakeroot_render(tmp_path), isolation_mode="slurm-step")
    state = {"steps": {"as151h-legit-1-10.151.0.101": "495.1"}, "fabric_step": "495.3"}
    sys_root = l40_sys(tmp_path / "sys")

    def lines(job):
        monkeypatch.setenv("SLURM_JOB_ID", job)
        return dict(ab.isolation_lines(plan, ALLOC_494, ab.parse_cpu_list("1-12"), state,
                                       layout_cpus=ab.parse_cpu_list("1-12"),
                                       sys_root=sys_root, runner=FakeSlurm(job), cgroup_fs=cg,
                                       proc_self_cgroup=me))
    a = lines("495")
    assert "isolation_mode" not in a and a["isolation.systemd_run_used"] == "0"  # R1R-3
    assert a["isolation.node.as151h-legit-1-10.151.0.101.slurm_step"] == "495.1"
    assert a["isolation.cleanup"] == "scancel-step;killwait=30;job-end-proctrack"
    assert a["isolation.pids_source"] == "cgroup.threads"
    assert a["isolation.slurm_alloc"].startswith("AllocTRES=cpu=64")
    assert json.loads(a["isolation.cpu_layout"])[0] == {
        "cpu": 1, "siblings": [1, 65], "core_id": "1", "package": "0", "numa_node": 0}
    assert set(ab_vsr_keys()) <= set(a)
    assert lines("777")["isolation_signature"] == a["isolation_signature"]


def ab_vsr_keys():
    import validate_seed_run as v
    return v.SLURM_STEP_METADATA


def test_the_tree_digest_follows_content_mode_and_links(tmp_path):
    root = tmp_path / "sandbox"
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "usr" / "bin" / "python3.12").write_bytes(b"elf")
    (root / "usr" / "bin" / "python3").symlink_to("python3.12")
    first = ab.tree_digest(str(root))
    assert ab.tree_digest(str(root), evict=True) == first
    (root / "usr" / "bin" / "python3.12").write_bytes(b"elf!")
    second = ab.tree_digest(str(root))
    os.chmod(root / "usr" / "bin" / "python3.12", 0o700)
    assert len({first, second, ab.tree_digest(str(root))}) == 3


# --- host records -----------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def sync_host(monkeypatch):
    """A documentation address (RFC 5737) as the configured sync host."""
    monkeypatch.setattr(ab, "MIRROR_HOST", "192.0.2.26")


def fake_proc(tmp_path, *, comms=("bash",), tcp_remote="0100007F:0016", hidepid=False):
    proc = tmp_path / "proc"
    (proc / "sys" / "kernel" / "random").mkdir(parents=True)
    (proc / "sys" / "kernel" / "random" / "boot_id").write_text("b-o-o-t\n")
    (proc / "sys" / "kernel" / "osrelease").write_text("6.8.0-142-generic\n")
    (proc / "sys" / "kernel" / "hostname").write_text("workstation-h100\n")
    (proc / "cpuinfo").write_text("processor\t: 0\nmicrocode\t: 0xa10113e\n\n"
                                  "processor\t: 1\nmicrocode\t: 0xa10113e\n")
    (proc / "self").mkdir()
    opts = "rw,hidepid=2" if hidepid else "rw,nosuid"
    (proc / "self" / "mountinfo").write_text(f"22 1 0:5 / /proc {opts} - proc proc rw\n")
    (proc / "1").mkdir()
    (proc / "1" / "status").write_text("Name:\tsystemd\n")
    for i, comm in enumerate(comms):
        (proc / str(100 + i)).mkdir()
        (proc / str(100 + i) / "comm").write_text(comm + "\n")
    (proc / "net").mkdir()
    head = "  sl  local_address rem_address   st\n"
    (proc / "net" / "tcp").write_text(head + f"   0: 0100007F:1F90 {tcp_remote} 01\n")
    (proc / "net" / "tcp6").write_text(head)
    return str(proc)


def test_host_records_on_a_quiet_host(tmp_path):
    doc = ab.host_env(proc_root=fake_proc(tmp_path))
    assert (doc["boot_id"], doc["kernel"], doc["microcode"], doc["hostname"]) == (
        "b-o-o-t", "6.8.0-142-generic", "0xa10113e", "workstation-h100")
    assert doc["lsyncd_ok"] is True


@pytest.mark.parametrize("kw", [{"comms": ("bash", "lsyncd")}, {"comms": ("rsync",)},
                                {"tcp_remote": "1A0200C0:0016"}])
def test_lsyncd_rsync_or_a_mirror_connection_fails_the_check(tmp_path, kw):
    assert ab.host_env(proc_root=fake_proc(tmp_path, **kw))["lsyncd_ok"] is False


def test_hidden_processes_make_the_check_unreadable(tmp_path):
    assert ab.host_env(proc_root=fake_proc(tmp_path, hidepid=True))["lsyncd_ok"] is None


def test_the_mirror_address_in_proc_net_tcp_form():
    assert ab._hex_ip("192.0.2.26") == "1A0200C0"


def test_without_a_configured_sync_host_only_the_processes_are_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(ab, "MIRROR_HOST", ab.SYNC_HOST_UNSET)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert ab.mirror_ip() is None
    doc = ab.host_env(proc_root=fake_proc(tmp_path / "a", tcp_remote="1A0200C0:0016"))
    assert doc["mirror_connections"] == [] and doc["lsyncd_ok"] is True
    doc = ab.host_env(proc_root=fake_proc(tmp_path / "b", comms=("lsyncd",)))
    assert doc["lsyncd_ok"] is False


def test_a_configured_sync_host_name_is_resolved_or_refused(monkeypatch):
    monkeypatch.setattr(ab, "MIRROR_HOST", "mirror.example.invalid")
    monkeypatch.setattr(ab.socket, "gethostbyname", lambda name: "192.0.2.26")
    assert ab.mirror_ip() == "192.0.2.26"

    def unresolved(name):
        raise OSError("no such host")
    monkeypatch.setattr(ab.socket, "gethostbyname", unresolved)
    with pytest.raises(ab.BackendError, match="does not resolve"):
        ab.mirror_ip()


# --- the affinity sampler ---------------------------------------------------------------------

def fake_scope(tmp_path, name, threads):
    """A cgroup with cgroup.threads and a /proc/<tid>/status per thread: {tid: (tgid, cpus)}."""
    cg = tmp_path / "cg" / "user.slice" / f"{name}.scope"
    cg.mkdir(parents=True, exist_ok=True)
    (cg / "cgroup.threads").write_text("".join(f"{t}\n" for t in threads))
    for tid, (tgid, cpus) in threads.items():
        if cpus is None:
            continue                    # listed, then gone
        d = tmp_path / "proc" / str(tid)
        d.mkdir(parents=True, exist_ok=True)
        (d / "status").write_text(f"Name:\tpy thon)\nTgid:\t{tgid}\nPid:\t{tid}\n"
                                  f"Cpus_allowed_list:\t{cpus}\n")
    return f"/user.slice/{name}.scope"


def test_the_sampler_records_every_thread_of_every_node(tmp_path):
    a = fake_scope(tmp_path, "a", {10: (10, "2-3"), 11: (10, "2-3"), 12: (12, None)})
    out = tmp_path / "snap.json"
    r = subprocess.run([sys.executable, str(SAMPLER), "--label", "start", "--output", str(out),
                        "--cgroup-root", str(tmp_path / "cg"), "--proc-root",
                        str(tmp_path / "proc"), "--node", f"as151h-legit-1-10.151.0.101={a}",
                        "--node", "missing=/user.slice/none.scope"], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stderr
    doc = json.loads(out.read_text())
    assert doc["schema"] == "seed-affinity-snapshot/1" and doc["label"] == "start"
    legit = doc["nodes"]["as151h-legit-1-10.151.0.101"]
    assert [(t["tid"], t["tgid"], t["name"], t["cpus_allowed_list"]) for t in legit["threads"]] \
        == [(10, 10, "py thon)", "2-3"), (11, 10, "py thon)", "2-3")]
    assert legit["vanished"] == 1 and legit["error"] is None
    assert doc["nodes"]["missing"]["threads"] == [] and doc["nodes"]["missing"]["error"]


@pytest.mark.parametrize("node", ["noequals", "x=relative/path"])
def test_the_sampler_refuses_a_bad_node(tmp_path, node):
    r = subprocess.run([sys.executable, str(SAMPLER), "--label", "x", "--output",
                        str(tmp_path / "o.json"), "--node", node], capture_output=True)
    assert r.returncode == 2


# --- cgroup_monitor.py --cgroup ---------------------------------------------------------------

def monitor_scope(tmp_path, rel):
    d = tmp_path / "cg" / rel
    d.mkdir(parents=True, exist_ok=True)
    (d / "cpu.stat").write_text("usage_usec 1000\nuser_usec 900\nsystem_usec 100\n"
                                "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\n")
    (d / "memory.current").write_text("4096\n")
    (d / "memory.peak").write_text("8192\n")
    (d / "memory.stat").write_text("anon 2048\nfile 1024\n")
    (d / "pids.current").write_text("3\n")


def test_the_monitor_samples_a_cgroup_named_by_its_path(tmp_path):
    monitor_scope(tmp_path, "user.slice/seed-R-a.scope")
    out = tmp_path / "m.csv"
    proc = subprocess.Popen([sys.executable, str(MONITOR), "--output", str(out), "--interval",
                             "0.05", "--cgroup-root", str(tmp_path / "cg"), "--cgroup",
                             "as150h-vdf-server-10.150.0.100=/user.slice/seed-R-a.scope"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = 100
    while deadline and (not out.exists() or len(out.read_text().splitlines()) < 3):
        proc.poll()
        deadline -= 1
        subprocess.run(["sleep", "0.05"])
    proc.send_signal(signal.SIGTERM)
    _out, err = proc.communicate(timeout=10)
    assert proc.returncode == 0, err
    rows = out.read_text().splitlines()
    assert rows[1].split(",")[3:] == ["as150h-vdf-server-10.150.0.100", "1000", "900", "100", "0",
                                      "4096", "8192", "2048", "1024", "3"]
    meta = json.loads((tmp_path / "m.csv.meta.json").read_text())
    assert meta["containers"]["as150h-vdf-server-10.150.0.100"] == {
        "id": None, "cgroup": str(tmp_path / "cg" / "user.slice" / "seed-R-a.scope"),
        "cpuset_effective": None, "source": "path"}


@pytest.mark.parametrize("spec", ["x", "x=relative", "x=/user.slice/absent.scope"])
def test_the_monitor_refuses_a_bad_cgroup(tmp_path, spec):
    r = subprocess.run([sys.executable, str(MONITOR), "--output", str(tmp_path / "m.csv"),
                        "--cgroup-root", str(tmp_path / "cg"), "--cgroup", spec],
                       capture_output=True, timeout=30)
    assert r.returncode != 0


# --- the driver (static: it starts nothing here) ----------------------------------------------

def test_the_driver_parses_and_never_calls_sudo_or_docker():
    assert subprocess.run(["bash", "-n", str(DRIVER)]).returncode == 0
    code = [line.split("#", 1)[0] for line in DRIVER.read_text().splitlines()]
    assert not any("sudo " in line or "docker " in line for line in code)


def test_the_monitor_starts_only_after_the_server_listens():
    """F-20's baseline is the idle server: the driver starts the monitor (and the first
    snapshot) after the server's listening line, never during its imports."""
    text = DRIVER.read_text()
    listening = text.index("until grep -q 'Server listening'")
    assert listening < text.index('tools/cgroup_monitor.py"') < text.index("--label start")


SMOKE = {"CAMPAIGN_PROFILE": "smoke"}


@pytest.mark.parametrize("env, says", [
    ({"CALCHECK": "2"}, "CALCHECK must be 0 or 1"),
    ({"SEED_PYTHON": ""}, "SEED_PYTHON must name the SEED emulator's python"),
    ({"APPTAINER_IMAGES": ""}, "APPTAINER_IMAGES must name the directory"),
    ({"ALLOW_UNBOUND_PILOT": "1", "CAMPAIGN_PROFILE": "campaign", "EXPERIMENT": "x"},
     "ALLOW_UNBOUND_PILOT=1 is for the smoke and pilot profiles only"),
    ({"ALLOW_UNBOUND_PILOT": "1", "CAMPAIGN_PROFILE": "smoke", "CALCHECK": "1"},
     "ALLOW_UNBOUND_PILOT=1 does not apply to CALCHECK=1"),
    # ARM=equix: a PoW arm of every manifest version (v13 has no Hashcash arm to name)
    ({"CALCHECK": "1", "ARM": "equix"}, "CALCHECK=1 renders the topology as ARM=vdf"),
    ({"CALCHECK": "1", "ATTACKER_K": "1"}, "CALCHECK_K_NOT_LARGEST"),
    ({"CALCHECK": "1", "DEFENSE": "off"}, "DEFENSE=off is the VDF arm's comparison-only"),
    ({**SMOKE, "FABRIC_METHOD": "aa-exec"}, "FABRIC_METHOD must be unshare or fakeroot"),
    ({**SMOKE, "FABRIC_METHOD": "fakeroot", "FABRIC_IMAGE": ""}, "FABRIC_METHOD=fakeroot needs FABRIC_IMAGE"),
    ({**SMOKE, "FABRIC_METHOD": "fakeroot", "FABRIC_IMAGE": "/nonexistent/fabric.sif"},
     "FABRIC_METHOD=fakeroot needs FABRIC_IMAGE"),
    ({**SMOKE, "FABRIC_IMAGE": "/x/fabric.sif"}, "FABRIC_IMAGE applies to FABRIC_METHOD=fakeroot only"),
    ({**SMOKE, "ISOLATION_MODE": "slurm"}, "ISOLATION_MODE must be systemd-scope or slurm-step"),
    ({**SMOKE, "ISOLATION_MODE": "slurm-step", "SLURM_JOB_ID": ""},
     "ISOLATION_MODE=slurm-step runs inside a Slurm allocation")])
def test_the_driver_refuses_before_starting_anything(tmp_path, env, says):
    full = {**os.environ, "ATTACKER_K": "1", "SEED_PYTHON": sys.executable,
            "APPTAINER_IMAGES": str(tmp_path), **env}
    full.pop("PROJECT_DIR", None)
    r = subprocess.run(["bash", str(DRIVER), "1"], capture_output=True, text=True, env=full,
                       cwd=str(PROJECT_ROOT), timeout=120)
    assert r.returncode == 1 and says in r.stderr, r.stderr


# --- the validator's affinity path (reuses test_seed_validator's consistent run) ---------------

import test_seed_validator as tsv  # noqa: E402
from test_seed_validator import _restore_validator_paths  # noqa: E402,F401  (autouse)

codes, make_run, vsr = tsv.codes, tsv.make_run, tsv.vsr


HOST_RECORDS = {"host_boot_id": "b-o-o-t", "host_kernel": "6.8.0-142-generic",
                "host_microcode": "0xa101148", "host_governor": "schedutil", "host_boost": "1"}


def affinity_run(tmp_path, *, snapshot_edit=None, drop=None, manifest=None):
    """make_run's consistent run as the Apptainer backend records it: pinning_method affinity,
    allow_unbound_pilot 0, no cgroup cpuset in the monitor's meta, and both snapshots with
    every container's threads on its assignment (the cpusets make_run gives the monitor)."""
    rd = make_run(tmp_path, manifest={"pinning_method": "affinity",
                                      "execution_backend": "apptainer",
                                      "allow_unbound_pilot": "0", **HOST_RECORDS,
                                      **(manifest or {})})
    # V-3: the calibration check recorded the same host (the Apptainer driver writes both)
    rel = vsr.read_manifest(str(rd / "run_manifest.txt")).get("calcheck_run_dir")
    if rel is not None:
        with open(pathlib.Path(vsr.CALIBRATION_ROOT) / rel / "run_manifest.txt", "a") as fh:
            fh.write("".join(f"{k}={v}\n" for k, v in HOST_RECORDS.items()))
    meta_path = rd / "docker-stats.csv.meta.json"
    meta = json.loads(meta_path.read_text())
    assigned = {c: e["cpuset_effective"] for c, e in meta["containers"].items()}
    for entry in meta["containers"].values():
        entry["cpuset_effective"] = None        # a user scope has no cpuset controller
    meta_path.write_text(json.dumps(meta))
    for label, name in (("start", "affinity-start.json"), ("end", "affinity-end.json")):
        doc = {"schema": "seed-affinity-snapshot/1", "label": label, "nodes": {
            c: {"cgroup": f"/{c}", "vanished": 0, "error": None,
                "threads": [{"tid": 10 + i, "tgid": 10, "name": "python3",
                             "cpus_allowed_list": cpus} for i in range(2)]}
            for c, cpus in assigned.items()}}
        if snapshot_edit is not None:
            snapshot_edit(label, doc)
        if drop != name:
            (rd / name).write_text(json.dumps(doc))
    return rd


def test_an_affinity_run_with_its_snapshots_is_valid(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["affinity_snapshots"]["threads"]


def test_the_same_run_without_the_affinity_method_is_void_on_its_cgroup_cpusets(tmp_path):
    rd = affinity_run(tmp_path)
    text = (rd / "run_manifest.txt").read_text()
    (rd / "run_manifest.txt").write_text(text.replace("pinning_method=affinity\n", ""))
    assert {"AFFINITY_UNOBSERVED"} <= codes(vsr.validate(str(rd), "attack"))


def test_a_thread_outside_its_assignment_is_void(tmp_path):
    def widen(label, doc):
        if label == "end":
            doc["nodes"][next(iter(sorted(doc["nodes"])))]["threads"][1][
                "cpus_allowed_list"] = "0-255"
    out = vsr.validate(str(affinity_run(tmp_path, snapshot_edit=widen)), "attack")
    assert "AFFINITY_MISMATCH" in codes(out)


@pytest.mark.parametrize("drop", ["affinity-start.json", "affinity-end.json"])
def test_a_missing_snapshot_is_void(tmp_path, drop):
    assert "AFFINITY_UNOBSERVED" in codes(vsr.validate(str(affinity_run(tmp_path, drop=drop)),
                                                       "attack"))


def test_a_node_without_threads_is_void(tmp_path):
    def empty(label, doc):
        doc["nodes"][next(iter(sorted(doc["nodes"])))]["threads"] = []
    out = vsr.validate(str(affinity_run(tmp_path, snapshot_edit=empty)), "attack")
    assert "AFFINITY_UNOBSERVED" in codes(out)


def test_a_node_whose_own_affinity_differs_is_void(tmp_path):
    rd = affinity_run(tmp_path)
    facts_path = next((rd / "nodes").glob("*.json"))
    facts = json.loads(facts_path.read_text())
    facts["sched_getaffinity"] = [0, 1, 2, 3, 4, 5]
    facts_path.write_text(json.dumps(facts))
    assert "AFFINITY_MISMATCH" in codes(vsr.validate(str(rd), "attack"))


def test_an_unknown_pinning_method_is_void(tmp_path):
    rd = make_run(tmp_path, manifest={"pinning_method": "hope"})
    assert "PINNING_METHOD" in codes(vsr.validate(str(rd), "attack"))


# --- plan §9: the isolation mode and its metadata ---------------------------------------------

def slurm_step_metadata(rd):
    """The isolation lines a slurm-step run records (isolation-lines), for every container."""
    m = vsr.read_manifest(str(rd / "run_manifest.txt"))
    out = {"isolation_mode": "slurm-step"}
    out.update({k: "x" for k in vsr.SLURM_STEP_METADATA})
    names = [k[len('container.'):-len('.id')] for k in m
             if k.startswith("container.") and k.endswith(".id")]
    out.update({f"isolation.node.{c}.slurm_step": "495.1" for c in names})
    # R1-5: the node steps' cgroup levels as read, leaf first (no quota, weight 100)
    levels = [{"cpu.max": "max 100000", "cpu.weight": "100", "memory.max": "max"},
              {"cpu.max": None, "cpu.weight": None, "memory.max": None}]
    out.update({f"isolation.node.{c}.cgroup_limits": json.dumps(levels) for c in names})
    return out


def test_a_slurm_step_run_with_its_metadata_is_valid(tmp_path):
    rd = affinity_run(tmp_path / "a")
    rd = affinity_run(tmp_path / "b", manifest=slurm_step_metadata(rd))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["isolation"] == {"mode": "slurm-step", "signature": "x"}


def test_a_slurm_step_run_without_its_metadata_is_void(tmp_path):
    full = slurm_step_metadata(affinity_run(tmp_path / "a"))
    node_key = next(k for k in full if k.startswith("isolation.node."))
    for drop in ("isolation_signature", "isolation.cleanup", node_key):
        rd = affinity_run(tmp_path / drop, manifest={**full, drop: None})
        assert "ISOLATION_METADATA_MISSING" in codes(vsr.validate(str(rd), "attack")), drop


def test_an_unknown_isolation_mode_is_void_and_none_is_the_default(tmp_path):
    assert "ISOLATION_MODE" in codes(vsr.validate(str(affinity_run(
        tmp_path / "a", manifest={"isolation_mode": "chroot"})), "attack"))
    out = vsr.validate(str(affinity_run(tmp_path / "b")), "attack")
    assert "isolation" not in out["report"]            # the default report is unchanged


# --- ALLOW_UNBOUND_PILOT is recorded and never campaign data (owner, 2026-10-30) ---------------

def test_an_apptainer_run_that_does_not_record_the_pilot_flag_is_void(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path, manifest={"allow_unbound_pilot": None})),
                       "attack")
    assert "UNBOUND_PILOT_FIELD" in codes(out)


def test_an_unbound_pilot_is_never_campaign_data_even_when_bound(tmp_path):
    """make_run's run is bound to its calibration check; the recorded flag alone VOIDs it."""
    out = vsr.validate(str(affinity_run(tmp_path, manifest={"allow_unbound_pilot": "1"})),
                       "attack", "campaign")
    assert codes(out) == {"UNBOUND_PILOT_CAMPAIGN"}


def test_an_unbound_pilot_validated_as_smoke_is_not_refused_for_the_flag(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path, manifest={"allow_unbound_pilot": "1"})),
                       "attack", "smoke")
    assert "UNBOUND_PILOT_CAMPAIGN" not in codes(out)
    assert out["report"]["allow_unbound_pilot"] == "1"


def test_an_unbound_preflight_must_record_the_flag(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path, manifest={
        "binding_preflight": "unbound-pilot"})), "attack")
    assert "UNBOUND_PILOT_FIELD" in codes(out)


def test_a_docker_run_records_no_pilot_flag_and_is_not_checked(tmp_path):
    out = vsr.validate(str(make_run(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID" and "allow_unbound_pilot" not in out["report"]


# --- E8: interference attribution from the snapshots (owner, 2026-10-30) -----------------------

def test_under_affinity_a_cpus_owner_comes_from_the_snapshots(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path)), "attack")
    interference = out["report"]["interference"]
    assert interference["owner_source"] == "affinity-snapshots"
    server = next(c for c in interference["cores"].values() if c["owners"] == ["vdf-server"])
    assert server["status"] == "measured"
    assert server["own_containers"] == [tsv.SERVER]
    assert "foreign_reason" not in server


def test_an_owner_on_several_cpus_stays_unattributed_and_only_flags(tmp_path):
    def widen(label, doc):
        threads = doc["nodes"][tsv.SERVER]["threads"]
        threads.append(dict(threads[0], tid=99, cpus_allowed_list="0-1"))
    out = vsr.validate(str(affinity_run(tmp_path, snapshot_edit=widen)), "attack")
    server = next(c for c in out["report"]["interference"]["cores"].values()
                  if c["owners"] == ["vdf-server"])
    assert "not separable per cpu (AQ-20)" in server["foreign_reason"]
    assert {"INTERFERENCE_UNMEASURED"} <= {f["code"] for f in out["report"]["flags"]}
    assert "INTERFERENCE_UNMEASURED" not in codes(out)     # a flag, never VOID


def test_a_docker_run_keeps_the_monitors_cpusets_for_attribution(tmp_path):
    interference = vsr.validate(str(make_run(tmp_path)), "attack")["report"]["interference"]
    assert "owner_source" not in interference


# --- host records: linger and host names --------------------------------------------------------

def test_host_records_carry_the_linger_state(tmp_path):
    assert ab.host_env(proc_root=fake_proc(tmp_path), linger="yes")["linger"] == "yes"
    assert ab.host_env(proc_root=fake_proc(tmp_path / "b"))["linger"] is None


@pytest.mark.parametrize("container, host", [
    ("as150h-vdf-server-10.150.0.100", "vdf-server"), ("as151h-legit-1-10.151.0.101", "legit-1"),
    ("as150brd-router0-10.150.0.254", None), ("as100rs-ix100-10.100.0.100", None)])
def test_the_calibration_checks_node_names_come_from_the_host_containers(container, host):
    assert ab.host_name(container) == host


# --- CALCHECK=1: the node scopes' throttle evidence (owner, 2026-10-30) -------------------------

sys.path.insert(0, str(SEED_DIR / "calibration"))
import container_calibration_check as cc  # noqa: E402
import test_seed_calcheck as tcc  # noqa: E402
# the analyses of tcc.synthetic() cells (three quantities) read the pinned copy of manifest
# v10, never the installed manifest (version-agnostic; owner, 2026-11-11)
from test_seed_calcheck import pinned_campaign  # noqa: E402,F401  (a fixture)


def cgroup_scope(root, rel, nr_throttled=0, cpu_max="max 100000", ancestors="max 100000"):
    parts = rel.strip("/").split("/")
    for i in range(1, len(parts)):
        d = root.joinpath(*parts[:i])
        d.mkdir(parents=True, exist_ok=True)
        (d / "cpu.max").write_text(ancestors + "\n")
    d = root.joinpath(*parts)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cpu.max").write_text(cpu_max + "\n")
    (d / "cpu.stat").write_text(f"usage_usec 10\nnr_periods 0\nnr_throttled {nr_throttled}\n"
                                f"throttled_usec 0\n")
    return d


def test_the_scope_evidence_reads_the_scope_and_every_ancestor(tmp_path):
    cgroup_scope(tmp_path, "user.slice/u.service/app.slice/n.scope", nr_throttled=7)
    got = cc.scope_throttle(str(tmp_path), "/user.slice/u.service/app.slice/n.scope")
    assert got["nr_throttled"] == 7
    assert list(got["cpu_max"]) == ["/user.slice/u.service/app.slice/n.scope",
                                    "/user.slice/u.service/app.slice", "/user.slice/u.service",
                                    "/user.slice"]
    assert cc.scope_throttle(str(tmp_path), "/absent.scope")["nr_throttled"] is None


def evidence(before=0, after=0, cpu_max="max 100000"):
    side = lambda n: {"cgroup": "/s", "nr_throttled": n,  # noqa: E731
                      "cpu_max": {"/s": cpu_max, "/": "max 100000"}}
    return {"before": side(before), "after": side(after)}


@pytest.mark.parametrize("entry, delta, unlimited", [
    (evidence(), 0, True), (evidence(3, 5), 2, True), (evidence(cpu_max="50000 100000"), 0, False),
    (evidence(None, 0), None, True), (None, None, False), ({"before": {}}, None, False)])
def test_host_throttle_needs_an_unchanged_count_and_no_quota(entry, delta, unlimited):
    got = cc.host_throttle(entry)
    assert (got["nr_throttled_delta"], got["cpu_max_unlimited"]) == (delta, unlimited)


def analyze_host_scope(tmp_path, cells, log):
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    for key, data in cells.items():
        node, condition = key.rsplit("-", 1)
        (raw / cc.raw_name(node, condition, tcc.CORE[node])).write_text(json.dumps(data))
    loads = tmp_path / "loads.json"
    loads.write_text(json.dumps(tcc.loads_of(tcc.loaded_as_planned(tcc.layout_of([])))))
    throttle = tmp_path / "throttle.json"
    if log is not None:
        throttle.write_text(json.dumps(log))
    code = cc.main(["analyze", "--raw", str(raw), "--out", str(tmp_path / "out"), "--loads",
                    str(loads), "--throttle-evidence", "host-scope", "--throttle-log",
                    str(throttle)])
    return code, json.loads((tmp_path / "out" / "calcheck_result.json").read_text())


def clean_log():
    return {f"{cond}/{node}": evidence() for node in tcc.NODES
            for cond in ("idle", "loaded", "idle_after")}


@pytest.mark.usefixtures("pinned_campaign")
def test_host_scope_evidence_replaces_the_in_node_count(tmp_path):
    """An Apptainer node's in-node count is the host root's: here it moved, and only the
    scope's own evidence is judged."""
    cells = {k: tcc.synthetic(throttled=3) for k in tcc.ALL}
    code, result = analyze_host_scope(tmp_path, cells, clean_log())
    assert code == 0 and result["overall"] == "PASS"
    assert result["throttle_evidence"] == "host-scope"
    vdf = result["cells"]["idle/legit-1"]["vdf"]
    assert (vdf["nr_throttled_delta"], vdf["pass_throttle"], vdf["throttle_evidence"]) == (
        0, True, "host-scope")


@pytest.mark.usefixtures("pinned_campaign")
@pytest.mark.parametrize("entry", [evidence(0, 2), evidence(cpu_max="50000 100000"), None])
def test_a_throttled_or_capped_scope_fails_its_gated_cell(tmp_path, entry):
    log = clean_log()
    log["idle/legit-1"] = entry
    code, result = analyze_host_scope(tmp_path, {k: tcc.synthetic() for k in tcc.ALL}, log)
    assert code == 1 and "CALCHECK_GATE_FAILED" in "".join(result["fail_reasons"])
    assert result["cells"]["idle/legit-1"]["equix"]["pass_throttle"] is False


@pytest.mark.usefixtures("pinned_campaign")
def test_without_a_throttle_log_every_cell_fails_its_throttle_criterion(tmp_path):
    code, result = analyze_host_scope(tmp_path, {k: tcc.synthetic() for k in tcc.ALL}, None)
    assert code == 1
    assert all(c["vdf"]["pass_throttle"] is False for c in result["cells"].values())


@pytest.mark.usefixtures("pinned_campaign")
def test_the_default_analysis_records_no_host_evidence(tmp_path):
    code, result = tcc.analyze(tmp_path, {k: tcc.synthetic() for k in tcc.ALL})
    assert code == 0 and "throttle_evidence" not in result
    assert "throttle_evidence" not in result["cells"]["idle/legit-1"]["vdf"]


def test_host_scope_analysis_needs_its_log():
    with pytest.raises(SystemExit):
        cc.main(["analyze", "--raw", "r", "--out", "o", "--loads", "l",
                 "--throttle-evidence", "host-scope"])


def test_the_orchestration_reads_every_node_scope_around_every_cell(tmp_path, monkeypatch):
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    root = tmp_path / "cg"
    scopes = {node: cgroup_scope(root, f"user.slice/app.slice/{node}.scope")
              for node in tcc.NODES}
    for node in tcc.NODES:
        (ctrl / f"{node}.ready.json").write_text("{}")

    def send(self, node, **cmd):          # the loaded legit cell is throttled twice
        if cmd == {"op": "measure", "condition": "loaded", "core": 1}:
            (scopes[node] / "cpu.stat").write_text("nr_throttled 2\n")
        return {"returncode": 0}
    monkeypatch.setattr(cc.Orchestrator, "send", send)
    monkeypatch.setattr(cc.time, "sleep", lambda _s: None)
    log = tmp_path / "throttle.json"
    assert cc.main(["orchestrate", "--ctrl", str(ctrl), "--log", str(tmp_path / "log.json"),
                    "--loads", str(tmp_path / "loads.json"), "--cgroup-root", str(root),
                    "--throttle-log", str(log)]
                   + [a for n in tcc.NODES for a in
                      ("--node-scope", f"{n}=/user.slice/app.slice/{n}.scope")]) == 0
    got = json.loads(log.read_text())
    assert sorted(got) == sorted(f"{c}/{n}" for n in tcc.NODES
                                 for c in ("idle", "loaded", "idle_after"))
    deltas = {k: cc.host_throttle(e)["nr_throttled_delta"] for k, e in got.items()}
    assert deltas["loaded/legit-1"] == 2
    assert {k: d for k, d in deltas.items() if k != "loaded/legit-1"} == {
        k: 0 for k in deltas if k != "loaded/legit-1"}
    assert all(cc.host_throttle(e)["cpu_max_unlimited"] for e in got.values())


@pytest.mark.parametrize("extra", [
    ["--node-scope", "vdf-server=/a.scope"],                       # not every node
    ["--node-scope", "vdf-server=relative", "--throttle-log", "t"],
    [a for n in ("vdf-server", "legit-1", "attacker-1") for a in ("--node-scope", f"{n}=/x")]])
def test_node_scopes_must_cover_every_node_and_have_a_log(tmp_path, extra):
    for node in tcc.NODES:
        (tmp_path / f"{node}.ready.json").write_text("{}")
    with pytest.raises(SystemExit):
        cc.main(["orchestrate", "--ctrl", str(tmp_path), "--log", str(tmp_path / "l"),
                 "--loads", str(tmp_path / "s"), *extra])


# --- plan §2.1: the two render keys (mandate 2026-10-30, §8 item 1) ----------------------------

V10_FIXTURE = HERE / "campaign_manifest_v10.json"
V11_FIXTURE = PROJECT_ROOT / "tests" / "readiness" / "fixtures" / "campaign_manifest_v11.json"
BACKEND_PIN_ENTRIES = {
    "execution_backend": {"value": "apptainer", "run_manifest_key": "execution_backend",
                          "scope": "all"},
    "pinning_method": {"value": "affinity", "run_manifest_key": "pinning_method",
                       "scope": "all"}}


@pytest.mark.parametrize("fixture", [V10_FIXTURE, V11_FIXTURE])
def test_a_manifest_that_pins_no_backend_is_refused(fixture):
    problems = ab.backend_pin_problems(json.loads(fixture.read_text()))
    assert [p.split(" ", 1)[0] for p in problems] == ["pinned.execution_backend",
                                                     "pinned.pinning_method"]


def test_a_manifest_that_pins_the_apptainer_backend_is_accepted(tmp_path):
    doc = json.loads(V11_FIXTURE.read_text())
    doc["pinned"].update(BACKEND_PIN_ENTRIES)
    assert ab.backend_pin_problems(doc) == []
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(doc))
    assert ab.main(["check-pins", "--campaign-manifest", str(path)]) == 0


@pytest.mark.parametrize("name, field, value", [
    ("execution_backend", "value", "docker"), ("pinning_method", "value", "cpuset"),
    ("execution_backend", "scope", "run"), ("pinning_method", "run_manifest_key", "pinning")])
def test_a_pin_of_another_value_scope_or_key_is_refused(tmp_path, capsys, name, field, value):
    doc = json.loads(V11_FIXTURE.read_text())
    doc["pinned"].update(json.loads(json.dumps(BACKEND_PIN_ENTRIES)))
    doc["pinned"][name][field] = value
    assert [p.split(" ", 1)[0] for p in ab.backend_pin_problems(doc)] == [f"pinned.{name}"]
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(doc))
    assert ab.main(["check-pins", "--campaign-manifest", str(path)]) == 1
    assert "does not pin the Apptainer backend" in capsys.readouterr().err


def test_the_driver_checks_the_pins_before_it_starts_and_renders_as_apptainer():
    text = DRIVER.read_text()
    check = text.index("backend check-pins")
    assert check < text.index('[[ -e "${RUN_DIR}" ]] && fail') < text.index("backend host-env")
    assert "BACKEND_NOT_PINNED" in text[check:check + 300]
    render = text[text.index('say "rendering'):text.index('"${SEED_PYTHON}" "${TOPOLOGY}"')]
    assert "SEED_BACKEND=apptainer SEED_PINNING_METHOD=affinity" in render
    run_comparison = (SEED_DIR / "run_comparison.sh").read_text()
    assert "SEED_BACKEND" not in run_comparison and "SEED_PINNING_METHOD" not in run_comparison


# --- host records: cpufreq state, V-3 (mandate 2026-10-30, §8 items 6-8, §12) ------------------

def fake_sys(tmp_path, governors=("schedutil", "schedutil"), boost="1", freqs=None):
    base = tmp_path / "sys" / "devices" / "system" / "cpu"
    for cpu, gov in enumerate(governors):
        d = base / f"cpu{cpu}" / "cpufreq"
        d.mkdir(parents=True)
        (d / "scaling_governor").write_text(gov + "\n")
        (d / "scaling_driver").write_text("acpi-cpufreq\n")
        (d / "scaling_cur_freq").write_text(f"{(freqs or {}).get(cpu, 1500000)}\n")
        (d.parent / f"node{0 if cpu < 2 else 1}").mkdir()
    (base / "cpufreq").mkdir(parents=True)
    if boost is not None:
        (base / "cpufreq" / "boost").write_text(boost + "\n")
    return str(tmp_path / "sys")


def test_host_records_carry_the_cpufreq_policy_and_each_cpus_frequency(tmp_path):
    doc = ab.host_env(proc_root=fake_proc(tmp_path), sys_root=fake_sys(
        tmp_path, freqs={1: 3691298}), cpus=[1, 0, 7])
    assert (doc["governor"], doc["cpufreq_driver"], doc["boost"]) == (
        "schedutil", "acpi-cpufreq", "1")
    assert doc["cpu_freq_khz"] == {"0": 1500000, "1": 3691298, "7": None}
    assert doc["cpu_numa_node"] == {"0": 0, "1": 0, "7": None}


def test_mixed_governors_or_no_boost_file_are_recorded_as_unknown(tmp_path):
    doc = ab.host_env(proc_root=fake_proc(tmp_path), sys_root=fake_sys(
        tmp_path, governors=("schedutil", "performance"), boost=None))
    assert doc["governor"] is None and doc["governor_values"] == ["performance", "schedutil"]
    assert doc["boost"] is None


@pytest.mark.parametrize("text, cpus", [("", []), ("3", [3]), ("8-9,12,16-17", [8, 9, 12, 16, 17]),
                                        ("12,8-9", [8, 9, 12])])
def test_the_host_cpu_list(text, cpus):
    assert ab.parse_cpu_list(text) == cpus


def test_the_driver_records_and_compares_the_cpufreq_policy():
    text = DRIVER.read_text()
    assert 'host-env --out "${STATE_DIR}/host_env_before.json" --gate --cpus "${RECORD_CPUS}"' in text
    assert 'host-env --out "${RUN_DIR}/host_env_after.json" --cpus "${RECORD_CPUS}"' in text
    # the override's ncores (HOST_CPUS, as run_comparison.sh sets it) is assigned once and never
    # reused: the functional runner test of 2026-10-31 caught a collision that fed the cpu list
    # to make_cpuset_override_attack.py's ncores
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert sum(1 for line in code if line.startswith("HOST_CPUS=")) == 1
    assert sum(1 for line in code if line.startswith("RECORD_CPUS=")) == 1
    assert 'override_args=(output "${HOST_CPUS}"' in text
    assert '"governor", "boost",' in text
    after = text[text.index("# ------------------------------------------------------------------ host records after the run"):]
    assert '"boot_id", "kernel", "microcode", "governor", "boost", "cpufreq_driver"' in after


V3_RUN = {"execution_backend": "apptainer", "host_boot_id": "b-1", "host_kernel": "6.8.0-142-generic",
          "host_microcode": "0xa101148", "host_governor": "schedutil", "host_boost": "1"}


def v3(tmp_path, monkeypatch, run=None, calcheck=None):
    rel = "experiments/results/misc/seed-calcheck-x/stateless/x_r1"
    d = tmp_path / rel
    d.mkdir(parents=True)
    ref = dict(V3_RUN, **(calcheck or {}))
    d.joinpath("run_manifest.txt").write_text(
        "".join(f"{k}={v}\n" for k, v in ref.items() if v is not None))
    monkeypatch.setattr(vsr, "CALIBRATION_ROOT", str(tmp_path))
    v = vsr.Validation(str(tmp_path / "run"), "attack")
    m = {k: v_ for k, v_ in dict(V3_RUN, calcheck_run_dir=rel, **(run or {})).items()
         if v_ is not None}
    vsr.check_host_identity(v, m)
    return v.voids


def test_v3_equal_host_records_pass(tmp_path, monkeypatch):
    assert v3(tmp_path, monkeypatch) == []


@pytest.mark.parametrize("key, value", [("host_boot_id", "b-2"), ("host_kernel", "6.8.0-143"),
                                        ("host_microcode", "0xa101149"),
                                        ("host_governor", "performance"), ("host_boost", "0")])
def test_v3_a_changed_host_record_is_void(tmp_path, monkeypatch, key, value):
    assert codes_of(v3(tmp_path, monkeypatch, run={key: value})) == ["HOST_IDENTITY_CHANGED"]


@pytest.mark.parametrize("side, value", [("run", None), ("run", "None"), ("calcheck", None)])
def test_v3_an_unrecorded_host_record_is_void(tmp_path, monkeypatch, side, value):
    edit = {"host_governor": value}
    voids = v3(tmp_path, monkeypatch, **({"run": edit} if side == "run" else {"calcheck": edit}))
    assert codes_of(voids) == ["HOST_IDENTITY_UNRECORDED"]


def test_v3_does_not_apply_to_a_docker_run(tmp_path, monkeypatch):
    assert v3(tmp_path, monkeypatch, run={"execution_backend": None, "host_boost": "0"}) == []


def codes_of(voids):
    return [x["reason_code"] for x in voids]


def test_an_affinity_run_whose_boost_differs_from_its_calibration_check_is_void(tmp_path):
    out = vsr.validate(str(affinity_run(tmp_path, manifest={"host_boost": "0"})), "attack")
    assert codes(out) == {"HOST_IDENTITY_CHANGED"}, out["void_reasons"]


# --- the pre-anchor fixes (the internal design notes, 2026-11-04) ----------------------------

def sync_proc(tmp_path, procs=(), conns=()):
    """A /proc with sync processes [(comm, uid, cmdline)] and mirror connections [uid]."""
    proc = pathlib.Path(fake_proc(tmp_path))
    for i, (comm, uid, cmdline) in enumerate(procs):
        d = proc / str(200 + i)
        d.mkdir()
        (d / "comm").write_text(comm + "\n")
        (d / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (d / "cmdline").write_text(cmdline.replace(" ", "\0") + "\0")
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
    rows = [f"   {i}: 0100007F:1F90 1A0200C0:0016 01 00000000:00000000 00:00000000 00000000 "
            f"{uid}" for i, uid in enumerate(conns)]
    (proc / "net" / "tcp").write_text(head + "".join(r + "\n" for r in rows))
    return str(proc)


def test_app6_another_users_rsync_is_recorded_not_blocking(tmp_path):
    me = os.getuid()
    doc = ab.host_env(proc_root=sync_proc(tmp_path, procs=[("rsync", me + 1, "rsync -a /x /y")],
                                          conns=[me + 1]),
                      uid=me, paths=["/data/run/DoS-VDF"])
    assert doc["lsyncd_ok"] is True and doc["sync_node_wide"] is True
    assert len(doc["sync_foreign_processes"]) == 1
    assert len(doc["sync_foreign_connections"]) == 1


@pytest.mark.parametrize("procs, conns", [
    ([("rsync", "ME", "rsync -a /x /y")], []),                        # our own rsync
    ([("lsyncd", "OTHER", "lsyncd /etc/lsyncd.conf")], ["ME"]),       # our mirror connection
    ([("rsync", "OTHER", "rsync -a /data/run/DoS-VDF/results h:/r")], []),   # campaign path
    ([("rsync", "OTHER", "rsync --server . /data/state/seed-apptainer")], [])])
def test_app6_our_sync_or_one_touching_campaign_paths_blocks(tmp_path, procs, conns):
    me = os.getuid()
    sub = lambda u: me if u == "ME" else me + 1
    doc = ab.host_env(proc_root=sync_proc(tmp_path, procs=[(c, sub(u), x) for c, u, x in procs],
                                          conns=[sub(u) for u in conns]),
                      uid=me, paths=["/data/run/DoS-VDF", "/data/state"])
    assert doc["lsyncd_ok"] is False and doc["sync_node_wide"] is True


def test_app6_the_driver_passes_the_campaign_paths_and_records_node_wide_sync():
    text = (PROJECT_ROOT / "experiments" / "seed" / "run_comparison_apptainer.sh").read_text()
    assert 'SYNC_PATHS="${PROJECT_DIR},${STATE_ROOT}"' in text
    assert text.count('--paths "${SYNC_PATHS}"') == 2
    for key in ("host_sync_node_wide", "host_sync_foreign_processes",
                "host_sync_foreign_connections", "host_sync_node_wide_after"):
        assert key in text


@pytest.mark.parametrize("levels, says", [
    ([{"cpu.max": "max 100000", "cpu.weight": "100", "memory.max": "max"}], None),
    ([{"cpu.max": "50000 100000", "cpu.weight": "100", "memory.max": "max"}], "quota"),
    ([{"cpu.max": None, "cpu.weight": "100", "memory.max": None},
      {"cpu.max": None, "cpu.weight": "50", "memory.max": None}], "cpu.weight '50'"),
    ([{"cpu.max": None, "cpu.weight": None, "memory.max": None}], "controller is off"),
    (None, "not read"), ([], "not read")])
def test_r1_5_the_cgroup_limit_rule(levels, says):
    got = ab.cgroup_limit_problems(levels)
    assert (got == []) if says is None else any(says in p for p in got), got


def test_r1_5_isolation_lines_read_the_node_cgroups(tmp_path, monkeypatch):
    cg, me, rel = fake_job_cgroup(tmp_path)
    leaf = pathlib.Path(cg) / rel.lstrip("/") / "step_1" / "user" / "task_special"
    (leaf / "cpu.weight").write_text("100\n")
    (leaf / "cpu.max").write_text("max 100000\n")
    (leaf / "memory.max").write_text("max\n")
    plan = ab.build_plan(**fakeroot_render(tmp_path), isolation_mode="slurm-step")
    state = {"steps": {"as151h-legit-1-10.151.0.101": "495.1"}, "fabric_step": "495.3"}
    monkeypatch.setenv("SLURM_JOB_ID", "495")
    lines = dict(ab.isolation_lines(plan, ALLOC_494, ab.parse_cpu_list("1-12"), state,
                                    layout_cpus=ab.parse_cpu_list("1-12"),
                                    sys_root=l40_sys(tmp_path / "sys"), runner=FakeSlurm("495"),
                                    cgroup_fs=cg, proc_self_cgroup=me))
    node_ = "as151h-legit-1-10.151.0.101"
    assert lines[f"isolation.node.{node_}.cgroup"].endswith("/step_1/user/task_special")
    levels = json.loads(lines[f"isolation.node.{node_}.cgroup_limits"])
    assert levels[0] == {"cpu.max": "max 100000", "cpu.weight": "100", "memory.max": "max"}
    assert ab.cgroup_limit_problems(levels) == []
    assert lines["isolation.cpu_limit"] == "none" and lines["isolation.memory_limit"] == "none"
    # R1R-12: worded as a policy; the run's own coverage is the driver's sibling_coverage line
    assert lines["isolation.sibling_policy"] == ("primary-threads-only;siblings-allocated;"
                                                 "siblings-measured-where-gate-watcher-v4-run;"
                                                 "cpu0-reserved")
    first = lines["isolation_signature"]
    (leaf / "cpu.max").write_text("50000 100000\n")
    lines = dict(ab.isolation_lines(plan, ALLOC_494, ab.parse_cpu_list("1-12"), state,
                                    layout_cpus=ab.parse_cpu_list("1-12"),
                                    sys_root=l40_sys(tmp_path / "sys2"), runner=FakeSlurm("495"),
                                    cgroup_fs=cg, proc_self_cgroup=me))
    assert lines["isolation.cpu_limit"] == "quota:50000 100000"
    assert lines["isolation_signature"] != first


def test_r1_5_a_slurm_step_run_with_a_quota_is_void(tmp_path):
    rd = affinity_run(tmp_path / "a")
    meta = slurm_step_metadata(rd)
    key = next(k for k in meta if k.endswith(".cgroup_limits"))
    meta[key] = json.dumps([{"cpu.max": "50000 100000", "cpu.weight": "100",
                             "memory.max": "max"}])
    rd = affinity_run(tmp_path / "b", manifest=meta)
    assert "ISOLATION_LIMIT" in codes(vsr.validate(str(rd), "attack"))
    meta[key] = "unread"
    rd = affinity_run(tmp_path / "c", manifest=meta)
    assert "ISOLATION_LIMIT" in codes(vsr.validate(str(rd), "attack"))


def test_r1r_3_the_driver_records_the_mode_after_the_render_and_the_start_before_up():
    """Fix round 2 (R1R-3). Textual (the Apptainer driver has no behavioural rig): the mode is
    written after the runs-index entry and before the image check, up_started=1 before
    `touch started` and `backend up`; isolation_lines no longer writes the mode (its test)."""
    text = DRIVER.read_text()
    index = text.index("tools/runs_index.py\" add")
    mode = text.index("printf 'isolation_mode=slurm-step\\n' >> \"${MANIFEST}\"")
    verify = text.index("image-verify")
    started = text.index("printf 'up_started=1\\n' >> \"${MANIFEST}\"")
    touch = text.index('touch "${CAMPAIGN_ATTEMPT_DIR}/started"')
    up = text.index('backend up --plan "${PLAN}"')
    assert index < mode < verify < started < touch < up
    assert text.count("isolation_mode=") == 1


# --- step 5 of the pre-anchor batch (2026-11-05): R1R-11, R1R-12, R1R-14 ------------------------

ROOTS = ["/data/run/DoS-VDF", "/tmp/seed-apptainer"]


@pytest.mark.parametrize("cmdline, blocks", [
    ("rsync -a /data/run/DoS-VDF-old/ /backup", False),      # a sibling name, not the root
    ("rsync -a /tmp/seed-apptainer2 /backup", False),
    ("rsync -a otherhost:/data/run/DoS-VDF /backup", False),  # a remote operand
    ("rsync -a rsync://h/data/run/DoS-VDF /backup", False),
    ("rsync -aHAX /data/ backup:", True),                     # an ancestor copies the checkout
    ("rsync -a /data/run /backup", True),
    ("rsync -a / /backup", True),
    ("rsync -a /tmp /backup", True),                          # holds the state root
    ("rsync --files-from=/data/run/DoS-VDF/list /a /b", True),  # an option's value
    ("rsync -a /data/run/DoS-VDF/results h:/r", True),
    ("rsync -a /x /y", False)])
def test_r1r11_the_path_test_respects_boundaries_and_ancestors(tmp_path, cmdline, blocks):
    me = os.getuid()
    proc = sync_proc(tmp_path, procs=[("rsync", me + 1, cmdline)])
    doc = ab.host_env(proc_root=proc, uid=me, paths=ROOTS)
    (entry,) = doc["sync_processes"]
    assert entry["touches_campaign_paths"] is blocks and entry["blocking"] is blocks
    assert doc["lsyncd_ok"] is (not blocks)


def test_r1r11_a_relative_operand_is_resolved_against_a_readable_cwd(tmp_path):
    me = os.getuid()
    proc = pathlib.Path(sync_proc(tmp_path, procs=[("rsync", me + 1, "rsync -a DoS-VDF/ /b")]))
    doc = ab.host_env(proc_root=str(proc), uid=me, paths=ROOTS)
    (entry,) = doc["sync_processes"]                     # another user's cwd is unreadable
    assert entry["blocking"] is False and entry["unresolved_relative_operands"] == ["DoS-VDF/"]
    os.symlink("/data/run", proc / "200" / "cwd")        # readable: resolved, it touches
    doc = ab.host_env(proc_root=str(proc), uid=me, paths=ROOTS)
    (entry,) = doc["sync_processes"]
    assert entry["blocking"] is True and entry["unresolved_relative_operands"] == []
    assert "cwd" in entry["inspected"]


def test_r1r11_a_process_that_vanished_between_the_scans_does_not_block(tmp_path, monkeypatch):
    me = os.getuid()
    proc = pathlib.Path(sync_proc(tmp_path, procs=[("rsync", me + 1, "rsync -a /x /y")]))

    def gone(proc_root, pid):
        shutil.rmtree(proc / str(pid))
        return None
    monkeypatch.setattr(ab, "_proc_uid", gone)
    doc = ab.host_env(proc_root=str(proc), uid=me, paths=ROOTS)
    assert doc["sync_processes"] == [] and doc["lsyncd_ok"] is True


def test_r1r11_an_unreadable_owner_of_a_live_process_still_blocks(tmp_path, monkeypatch):
    me = os.getuid()
    proc = sync_proc(tmp_path, procs=[("rsync", me + 1, "rsync -a /x /y")])
    monkeypatch.setattr(ab, "_proc_uid", lambda proc_root, pid: None)
    doc = ab.host_env(proc_root=proc, uid=me, paths=ROOTS)
    assert doc["sync_processes"][0]["blocking"] is True and doc["lsyncd_ok"] is False


@pytest.mark.parametrize("levels, says", [
    ([{"cpu.max": "", "cpu.weight": "100"}], "malformed"),
    ([{"cpu.max": 5, "cpu.weight": "100"}], "malformed"),
    ([{"cpu.max": "max 100000", "cpu.weight": 100}], "malformed"),
    ([{"cpu.max": "max 100000", "cpu.weight": "100"},
      {"cpu.max": None, "cpu.weight": "100"}, {"cpu.max": None, "cpu.weight": None}],
     "was not read"),
    ([{"cpu.max": "max 100000", "cpu.weight": "100"},
      {"cpu.max": "max 100000", "cpu.weight": None}, {"cpu.max": None, "cpu.weight": None}],
     "was not read")])
def test_r1r12_unread_or_malformed_levels_are_problems_not_crashes(levels, says):
    got = ab.cgroup_limit_problems(levels)
    assert any(says in p for p in got), got


def test_r1r12_a_full_read_path_passes_and_the_root_may_lack_the_files():
    levels = [{"cpu.max": "max 100000", "cpu.weight": "100", "memory.max": "max"},
              {"cpu.max": "max 100000", "cpu.weight": "100", "memory.max": "max"},
              {"cpu.max": None, "cpu.weight": None, "memory.max": None}]
    assert ab.cgroup_limit_problems(levels) == []
    assert ab._derived_limits({"n": [{"cpu.max": 5, "memory.max": "max"}]}) == ("quota:5", "none")


def test_r1r14_the_ownership_walk_covers_every_rw_bind_source_and_this_runs_dir(tmp_path):
    uid, gid = os.getuid(), os.getgid()
    plan = ab.build_plan(**fakeroot_render(tmp_path, idmap={
        "uid": [[0, uid, 1], [1, uid + 1_000_000, 65536]],
        "gid": [[0, gid, 1], [1, gid + 1_000_000, 65536]]}))
    checkout = tmp_path / "checkout"
    run_dir = checkout / "experiments" / "results" / "exp" / "r1"
    other = checkout / "experiments" / "results" / "exp" / "r0"
    for d in (run_dir, other, checkout / "src"):
        d.mkdir(parents=True)
    (run_dir / "server.log").write_text("x\n")
    (other / "server.log").write_text("x\n")
    (checkout / "src" / "a.py").write_text("x\n")
    plan["run_dir"] = str(run_dir)
    plan["nodes"][0]["binds"].append([str(checkout), "/repo", "rw"])
    plan["nodes"][0]["binds"].append([str(tmp_path / "ro-only"), "/ro", "ro"])
    (tmp_path / "ro-only").mkdir()
    (tmp_path / "ro-only" / "x").write_text("x\n")
    plan_file = tmp_path / "plan.json"
    plan_file.write_text("{}")
    pathlib.Path(plan["state_dir"]).mkdir(parents=True, exist_ok=True)
    assert ab.fabric_ownership_problems(plan, str(plan_file)) == []
    plan["fabric"]["idmap"]["uid"][1] = [1, uid, 1]          # every own file now "subordinate"
    flagged = {p.split(":")[0] for p in ab.fabric_ownership_problems(plan, str(plan_file))}
    assert str(run_dir / "server.log") in flagged and str(checkout / "src" / "a.py") in flagged
    assert str(other / "server.log") not in flagged          # another run's tree is its own
    assert str(tmp_path / "ro-only" / "x") not in flagged    # a read-only bind



@pytest.mark.parametrize("idx", ["1/../..", "0", "-1", "01", "1a", ""])
def test_r1r14_the_driver_refuses_a_run_index_that_is_not_a_positive_integer(idx):
    driver = PROJECT_ROOT / "experiments" / "seed" / "run_comparison_apptainer.sh"
    out = subprocess.run(["bash", str(driver), idx], capture_output=True, text=True,
                         env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"),
                              "HOST_PYTHON": sys.executable}, timeout=60)
    if idx == "":                        # an empty argument is the default index 1: it goes on
        assert "RUN_IDX" not in out.stderr
        return
    assert out.returncode == 1 and "is not a positive integer" in out.stderr, out.stderr
