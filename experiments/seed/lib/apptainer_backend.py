#!/usr/bin/env python3
"""The Apptainer execution backend of the SEED comparison (the IN SCOPE subset
of the internal design notes). run_comparison_apptainer.sh
runs it; nothing on the Docker path imports it.

The rendered ``output/`` directory and the cpuset override are the spec, as for Docker
(plan §2.2): the compose file gives every service's container name, networks, addresses and
volumes, the override its cpus, hostname and sysctls, and ``output/<service>/`` its Dockerfile
and the per-run files that Dockerfile copies. Nothing is built at run time: each service's
software (the Dockerfile up to its first COPY: the base image, the apt and pip lines) is a
**software key** whose image was built beforehand (``image-defs``, ``image-build``); the
per-run files are bound in (§5.1).

Subcommands:

  image-defs  --output-dir D --images-dir I       one Apptainer definition file per software
                                                  key of a render (I/<key>/image.def)
  image-build --images-dir I --key K               build I/<key>/image.sif (--fakeroot), its
                                                  sandbox, the tree digest and the versions
  image-verify --images-dir I --key K [--evict]    the sandbox's tree digest against image.json
  plan        ... [--isolation-mode systemd-scope|slurm-step]
                  [--fabric-method unshare|fakeroot] [--fabric-image DIR]
                                                  the node plan of a render (apptainer-plan.json)
  fabric-sandbox --image-dir DIR                   the fakeroot fabric's sandbox, built once from
                                                  DIR/image.sif (no --fakeroot: every file is the
                                                  user's), its tree digest and DIR/fabric-sandbox.json
  fabric      --plan P --state S                   run as root of a user namespace: bridges, one
                                                  network and UTS namespace per node, veths,
                                                  addresses, hostnames, sysctls; then waits
  up          --plan P                             the fabric scope, then one scope per node
  down        --plan P                             stop every node scope, then the fabric;
                                                  verify that no unit of the run remains
  host-env    --out F [--gate] [--cpus LIST]       boot_id, kernel, microcode, the user's
                                                  linger state, the cpufreq governor, driver and
                                                  boost, every listed cpu's scaling_cur_freq,
                                                  and the lsyncd check (owner APP-6: no sync
                                                  process of ours or touching --paths, no
                                                  mirror connection of ours; others recorded)
  manifest-lines --plan P [--recorded MANIFEST]   container.<name>.id/.image and image lines
  check-pins --campaign-manifest M                 the manifest pins this backend (plan §2.1):
                                                  execution_backend apptainer and pinning_method
                                                  affinity, both for every run (scope all)
  cgroups --plan P [--by-host]                     every node scope's cgroup after up (by host
                                                  name: the calibration check's nodes)
  fabric-ownership --plan P                        the fakeroot fabric's post-run check: no file
                                                  under the plan file or the state directory is
                                                  owned by a subordinate uid or gid, and the run's
                                                  own Apptainer tmp directory is gone
  stale-rootfs [--dirs D,...] [--state-root R]     refuse while an Apptainer temporary sandbox
                                                  (rootfs-*) of the user exists (default /tmp
                                                  and $TMPDIR), or a run state directory left
                                                  under R (a cut run's: owner decision 1,
                                                  2026-11-03)
  remove-run-state --plan P                        the fakeroot fabric's run: remove the run's
                                                  state directory after the teardown (through the
                                                  fabric sandbox under --fakeroot when needed)
  remove-stale-state --path P --state-root R --fabric-image DIR
                                                  remove one cut run's state directory P (a
                                                  direct child of R), the same way
  cpu-mhz-sample --cpus L --out F [--interval S]   report only (owner decision 2): every S
                                                  seconds each cpu's /proc/cpuinfo "cpu MHz",
                                                  until SIGTERM
  cpu-mhz-summary --csv F                          its first, middle and last sample per cpu
  check-allocation --map-cpus L --allowed L        slurm-step: every cpu of the map inside the
                                                  allocation, a primary thread whose siblings are
                                                  allocated and unused, not cpu 0, on NUMA node 0
  isolation-lines --plan P --allowed L --map-cpus L
                                                  slurm-step: the isolation metadata after up
  cotenancy --out F --label L                      slurm-step: the node's other jobs, its
                                                  allocation and other users' processes
                                                  (report only)
  free-space --paths P,... --floor-mib N [--experiment-dir D]
                                                  refuse below max(N, 3 x the experiment's
                                                  largest run directory) free on any path

A node's launch chain (§5.5; P-3 and P-4 of PROGRESS.md). Under the plan's isolation mode
slurm-step (the internal design notes §7), the systemd-run prefix is
``srun --overlap --mpi=none --nodes=1 --ntasks=1 --cpus-per-task=1 --cpu-bind=none --input=none
--job-name=<unit> --`` (one Slurm job step per node and one for the fabric; down scancels them)
and everything after "--" is the same:

  systemd-run --user --scope --unit=<prefix><service> -p CPUWeight=100 -p TimeoutStopSec=30
    -- taskset -c <cpus> numactl --membind=0
       nsenter --target <node holder> --user --net --uts --preserve-credentials
       -- env -i PATH=... LANG=C.UTF-8
          apptainer exec --contain --pid --ipc --cleanenv --no-home --pwd / <binds> <sandbox>
            setarch x86_64 -R /start.sh

The fabric (fabric_argv) is built one of two ways, chosen in the plan, never as a fallback:

  unshare   (the default)  taskset -c <harness> unshare --user --map-root-user --net --mount
                           --fork -- python3 apptainer_backend.py fabric ...  (one-uid map, P-3)
  fakeroot  (cluster-l40)  taskset -c <harness> apptainer exec --fakeroot --net --network none
                           --contain --no-home --cleanenv <binds> <fabric image>
                           python3 apptainer_backend.py fabric ...
                           (the internal design notes, decision 2). The
                           fabric function runs unchanged inside the fabric image
                           (fabric_image.def), run from its sandbox directory (fabric-sandbox: no
                           per-run extraction to /tmp/rootfs-*) with the run's own Apptainer tmp
                           directory (<state>/apptainer-tmp, removed by down); the backend
                           directory, the plan file and the state directory are bound at their
                           own paths. Its user namespace must map
                           exactly 0 -> the user's own id and 1.. -> the user's one /etc/subuid
                           and /etc/subgid range, and the fabric process must run as namespace
                           uid and gid 0 (checked by up); fabric-ownership checks after the run
                           that nothing under the bound plan and state paths belongs to a
                           subordinate id.

Exit status: 0 success, 1 failure (one FATAL line), 2 usage error.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

PLAN_SCHEMA = "seed-apptainer-plan/1"
IMAGE_SCHEMA = "seed-apptainer-image/1"
HOST_ENV_SCHEMA = "seed-host-env/1"
SOFTWARE_KEY_RE = re.compile(r"^[0-9a-f]{64}$")
DUMMY_KEY_RE = re.compile(r"^[0-9a-f]{32}$")
# seedemu's container names (make_cpuset_override_attack.py's _SEED_NAME_RE)
SEED_NAME_RE = re.compile(r"^as(\d+)(h|rs|brd|r|cs)-(.+)-(\d{1,3}(?:\.\d{1,3}){3})$")
NODE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
STOP_TIMEOUT_S = 30                 # run_comparison.sh: docker compose down -t 30
CPU_WEIGHT = 100                    # P-4: the default weight; turns the cpu controller on
# the host that lsyncd or rsync mirrors this machine to: a name or an IPv4 address. With the
# placeholder default no mirror connection is looked for (the sync processes still are).
SYNC_HOST_UNSET = "sync-host.example.invalid"
MIRROR_HOST = os.environ.get("APPTAINER_SYNC_HOST", SYNC_HOST_UNSET)
SYNC_COMMS = ("lsyncd", "rsync")
# plan §2.1: the two render keys a campaign manifest pins for this backend (v11)
BACKEND_PINS = (("execution_backend", "apptainer"), ("pinning_method", "affinity"))
# the fabric's two ways (module docstring); the fakeroot one runs in a dedicated fabric image
FABRIC_METHODS = ("unshare", "fakeroot")
FAKEROOT_FABRIC_FLAGS = ("--fakeroot", "--net", "--network", "none", "--contain", "--no-home",
                         "--cleanenv")
SUBUID_FILE = "/etc/subuid"
# owner decision 2 (2026-11-03): the explicit value of a cpufreq field on a host without the
# cpufreq sysfs interface, with the evidence recorded beside it (cpufreq_interface = absent)
NOT_EXPOSED = "not exposed by host"
ISOLATION_MODES = ("systemd-scope", "slurm-step")
CGROUP_FS = "/sys/fs/cgroup"
FABRIC_TMP = "apptainer-tmp"            # the run's own Apptainer tmp directory, under the state dir
FABRIC_SANDBOX_RECORD = "fabric-sandbox.json"
FABRIC_SANDBOX_SCHEMA = "seed-apptainer-fabric-sandbox/1"
SLURM_STEP_FLAGS = ("--overlap", "--mpi=none", "--nodes=1", "--ntasks=1", "--cpus-per-task=1",
                    "--cpu-bind=none", "--input=none")
SUBGID_FILE = "/etc/subgid"


class BackendError(Exception):
    pass


def _fatal(msg):
    print(f"FATAL: {msg}", file=sys.stderr)
    return 1


def _write_json(path, doc):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def _load_json(path):
    with open(path) as fh:
        return json.load(fh)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ------------------------------------------------------------------ software keys and images

def split_dockerfile(text):
    """(cut, files): the Dockerfile up to its first COPY, and the per-run files after it as
    [{"src", "dst", "chmod_x"}]. After the first COPY only COPY, ``RUN chmod +x <path>`` and
    ``CMD ["/start.sh"]`` may follow: anything else would have to be built per run, which this
    backend never does (BackendError)."""
    lines = text.splitlines()
    first = next((i for i, line in enumerate(lines) if line.startswith("COPY ")), None)
    if first is None:
        raise BackendError("the Dockerfile copies no file (no COPY line)")
    cut = "\n".join(lines[:first]) + "\n"
    files, chmod = [], set()
    for line in lines[first:]:
        if not line.strip():
            continue
        parts = line.split()
        if parts[0] == "COPY" and len(parts) == 3:
            files.append({"src": parts[1], "dst": parts[2]})
        elif parts[:3] == ["RUN", "chmod", "+x"] and len(parts) == 4:
            chmod.add(parts[3])
        elif line.strip() == 'CMD ["/start.sh"]':
            continue
        else:
            raise BackendError(f"Dockerfile line after the first COPY is not a per-run file: "
                               f"{line!r}")
    for f in files:
        f["chmod_x"] = f["dst"] in chmod
    missing = chmod - {f["dst"] for f in files}
    if missing:
        raise BackendError(f"chmod +x of a path no COPY line provides: {sorted(missing)}")
    return cut, files


def software_key(cut):
    return hashlib.sha256(cut.encode("utf-8")).hexdigest()


def base_images(output_dir):
    """{dummy digest: base image} of the render's output/dummies (seedemu's FROM aliases)."""
    out = {}
    root = os.path.join(output_dir, "dummies")
    for name in sorted(os.listdir(root)) if os.path.isdir(root) else ():
        with open(os.path.join(root, name)) as fh:
            text = fh.read().strip()
        if DUMMY_KEY_RE.match(name) and text.startswith("FROM ") and "\n" not in text:
            out[name] = text[len("FROM "):].strip()
    return out


def definition(cut, bases):
    """The Apptainer definition file of a Dockerfile cut: the same base image, then every RUN
    line as its own ``/bin/sh -c`` (as Docker runs it), under ``set -e``; an ``ARG NAME=VALUE``
    becomes an exported variable, as Docker gives it to the RUN lines that follow."""
    lines = cut.splitlines()
    if not lines or not lines[0].startswith("FROM "):
        raise BackendError("the Dockerfile does not start with FROM")
    alias = lines[0][len("FROM "):].strip()
    base = bases.get(alias, alias)
    post = ["    set -e"]
    for line in lines[1:]:
        if not line.strip():
            continue
        word, _, rest = line.partition(" ")
        if word == "ARG" and "=" in rest:
            post.append(f"    export {rest.strip()}")
        elif word == "RUN":
            post.append(f"    /bin/sh -c {shlex.quote(rest.strip())}")
        else:
            raise BackendError(f"no definition-file equivalent for {line!r}")
    key = software_key(cut)
    return (f"Bootstrap: docker\nFrom: {base}\n\n"
            f"%labels\n    org.dos-vdf.seed.software_key {key}\n\n"
            "%post\n" + "\n".join(post) + "\n"), base


def render_services(compose):
    """[(service, container_name)] of a compose document, without seedemu's FROM aliases."""
    out = []
    for service, spec in (compose.get("services") or {}).items():
        if DUMMY_KEY_RE.match(service):
            continue
        name = (spec or {}).get("container_name")
        if not name:
            raise BackendError(f"service {service} has no container_name")
        out.append((service, name))
    return out


def image_defs(output_dir, images_dir):
    """Write images_dir/<key>/image.def for every software key of the render (an existing one
    must be identical); return {key: {"base", "services"}}."""
    bases = base_images(output_dir)
    keys = {}
    for service in sorted(os.listdir(output_dir)):
        path = os.path.join(output_dir, service, "Dockerfile")
        if not os.path.isfile(path):
            continue
        with open(path) as fh:
            cut, _files = split_dockerfile(fh.read())
        text, base = definition(cut, bases)
        key = software_key(cut)
        entry = keys.setdefault(key, {"base": base, "services": [], "cut": cut})
        entry["services"].append(service)
        target = os.path.join(images_dir, key, "image.def")
        if os.path.exists(target):
            with open(target) as fh:
                if fh.read() != text:
                    raise BackendError(f"{target} differs from the definition this render needs")
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w") as fh:
                fh.write(text)
            with open(os.path.join(images_dir, key, "dockerfile-cut.txt"), "w") as fh:
                fh.write(cut)
    return keys


def tree_digest(root, evict=False):
    """sha256 of the sandbox's tree manifest: one line per entry, sorted by path: type, mode,
    path and the file's sha256 (or a symlink's target). ``evict`` first drops each file's
    clean page-cache pages (POSIX_FADV_DONTNEED), so that the read places them anew under the
    reader's memory policy (run under numactl --membind=0: §5.2 (b) risk (ii))."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            mode = f"{stat.S_IMODE(st.st_mode):04o}"
            if stat.S_ISLNK(st.st_mode):
                entries.append(f"l {mode} {rel} -> {os.readlink(path)}")
            elif stat.S_ISDIR(st.st_mode):
                entries.append(f"d {mode} {rel}")
            elif stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    if evict:
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                    while True:
                        block = os.read(fd, 1 << 20)
                        if not block:
                            break
                        h.update(block)
                finally:
                    os.close(fd)
                entries.append(f"f {mode} {rel} {h.hexdigest()}")
            else:
                entries.append(f"o {mode} {rel}")
    entries.sort()
    return hashlib.sha256(("\n".join(entries) + "\n").encode("utf-8", "surrogateescape")).hexdigest()


VERSIONS_PY = r"""
import json, ssl, sys
out = {"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION}
try:
    import Crypto
    out["pycryptodome"] = Crypto.__version__
except ImportError:
    out["pycryptodome"] = None
try:
    import gmpy2
    out["gmpy2"] = gmpy2.version()
except ImportError:
    out["gmpy2"] = None
print(json.dumps(out))
"""


def _apptainer():
    path = shutil.which("apptainer")
    if path is None:
        raise BackendError("apptainer is not on PATH")
    return path


def image_build(images_dir, key, numactl=True):
    """Build images_dir/<key>/image.sif with --fakeroot from its image.def, extract the sandbox
    (without --fakeroot: every file is the user's), and record image.json: the SIF's sha256,
    the sandbox tree digest and the python, pycryptodome, gmpy2 and openssl versions. The
    build runs under numactl --membind=0 so the sandbox's page cache starts on node 0."""
    if not SOFTWARE_KEY_RE.match(key):
        raise BackendError(f"not a software key: {key!r}")
    d = os.path.join(images_dir, key)
    definition_path, sif, sandbox = (os.path.join(d, n) for n in ("image.def", "image.sif",
                                                                  "sandbox"))
    if not os.path.isfile(definition_path):
        raise BackendError(f"{definition_path} does not exist (image-defs first)")
    if os.path.exists(sif) or os.path.exists(sandbox):
        raise BackendError(f"{d} already holds an image: remove it first")
    pre = ["numactl", "--membind=0"] if numactl else []
    app = _apptainer()
    started = utc_now()
    with open(os.path.join(d, "build.log"), "w") as log:
        for argv in ([*pre, app, "build", "--fakeroot", sif, definition_path],
                     [*pre, app, "build", "--sandbox", sandbox, sif]):
            log.write(f"$ {shlex.join(argv)}\n")
            log.flush()
            r = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, cwd=d)
            if r.returncode != 0:
                raise BackendError(f"{shlex.join(argv)} exited {r.returncode} (see {d}/build.log)")
    foreign = subprocess.run(["find", sandbox, "!", "-user", str(os.getuid()), "-print", "-quit"],
                             capture_output=True, text=True)
    if foreign.stdout.strip():
        raise BackendError(f"{sandbox} holds a file of another owner: {foreign.stdout.strip()}")
    versions = subprocess.run([app, "exec", "--contain", "--no-home", "--cleanenv", sandbox,
                               "python3", "-c", VERSIONS_PY], capture_output=True, text=True)
    if versions.returncode != 0:
        raise BackendError(f"cannot read the versions in {sandbox}: {versions.stderr.strip()}")
    version_line = subprocess.run([app, "version"], capture_output=True, text=True)
    doc = {"schema": IMAGE_SCHEMA, "software_key": key,
           "definition_sha256": _sha256_file(definition_path),
           "sif_sha256": _sha256_file(sif),
           "tree_sha256": tree_digest(sandbox),
           "versions": json.loads(versions.stdout.strip().splitlines()[-1]),
           "apptainer_version": version_line.stdout.strip(),
           "built_start_utc": started, "built_end_utc": utc_now()}
    _write_json(os.path.join(d, "image.json"), doc)
    return doc


def load_image(images_dir, key):
    """image.json of a built image, with its sandbox path; BackendError when absent."""
    d = os.path.join(images_dir, key)
    try:
        doc = _load_json(os.path.join(d, "image.json"))
    except (OSError, ValueError) as exc:
        raise BackendError(f"no built image for software key {key} under {images_dir} ({exc})")
    if doc.get("schema") != IMAGE_SCHEMA or doc.get("software_key") != key:
        raise BackendError(f"{d}/image.json is not the image of key {key}")
    doc["sandbox"] = os.path.join(d, "sandbox")
    if not os.path.isdir(doc["sandbox"]):
        raise BackendError(f"{doc['sandbox']} is missing")
    return doc


# ------------------------------------------------------------------ the node plan

def _bind_spec(volume, empty_file, where):
    """(source, target, mode) of one compose volume; the source /dev/null (the clients' empty
    master key, M6) becomes an empty regular file (P-2: device nodes are nodev in a user
    namespace)."""
    if isinstance(volume, str):                 # the override's "SRC:DST:ro"
        parts = volume.split(":")
        if len(parts) not in (2, 3) or (len(parts) == 3 and parts[2] not in ("ro", "rw")):
            raise BackendError(f"{where}: volume {volume!r} is not SRC:DST[:ro|rw]")
        source, target, mode = parts[0], parts[1], parts[2] if len(parts) == 3 else "rw"
    elif isinstance(volume, dict) and volume.get("type") == "bind":
        source, target = volume.get("source"), volume.get("target")
        mode = "ro" if volume.get("read_only") else "rw"
    else:
        raise BackendError(f"{where}: volume {volume!r} is not a bind mount")
    if not source or not target or not os.path.isabs(source) or not os.path.isabs(target):
        raise BackendError(f"{where}: volume {volume!r} needs absolute paths")
    if source == "/dev/null":
        source = empty_file
    return [source, target, mode]


def _merge(compose_service, override_service):
    """The compose service with the override applied as Compose merges it: scalars replaced,
    volumes appended, sysctls merged."""
    merged = dict(compose_service)
    for key, value in (override_service or {}).items():
        if key == "volumes":
            merged["volumes"] = list(merged.get("volumes") or []) + list(value or [])
        elif key == "sysctls":
            sysctls = dict(merged.get("sysctls") or {})
            sysctls.update(value or {})
            merged["sysctls"] = sysctls
        else:
            merged[key] = value
    return merged


def build_plan(*, compose, override, output_dir, images_dir, project_dir, run_dir, state_dir,
               unit_prefix, harness_cpus, apptainer, hostname_source=None,
               fabric_method="unshare", fabric_image=None, idmap_source=None,
               isolation_mode="systemd-scope"):
    """The node plan: every service of the render with its container name, cpus, hostname,
    sysctls, interfaces, binds, per-run files and image, plus the networks (bridges). Refuses
    a service without cpus in the override, an image that is not built, a network without a
    subnet and an address outside its subnet. ``fabric_method`` fakeroot (module docstring)
    needs ``fabric_image`` (a SIF file; its sha256 is recorded) and records the id maps the
    fabric's user namespace must have (``idmap_source``, default fakeroot_idmap); the default
    unshare plan has no fabric method key, as before."""
    hostname_source = hostname_source or (lambda: secrets.token_hex(6))
    if isolation_mode not in ISOLATION_MODES:
        raise BackendError(f"isolation mode {isolation_mode!r} is not one of "
                           f"{', '.join(ISOLATION_MODES)}")
    fabric = fabric_spec(fabric_method, fabric_image, state_dir, run_dir, unit_prefix,
                         idmap_source or fakeroot_idmap)
    services = render_services(compose)
    over = (override or {}).get("services") or {}
    networks, bridge_of = {}, {}
    for i, (name, spec) in enumerate(sorted((compose.get("networks") or {}).items())):
        try:
            subnet = ipaddress.ip_network(spec["ipam"]["config"][0]["subnet"])
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise BackendError(f"network {name} has no subnet ({exc})")
        mtu = int(((spec.get("driver_opts") or {}).get("com.docker.network.driver.mtu")) or 1500)
        bridge_of[name] = f"sb{i}"
        networks[name] = {"bridge": bridge_of[name], "subnet": str(subnet), "mtu": mtu}
    empty_file = os.path.join(state_dir, "empty-master-key")
    nodes = []
    for index, (service, container) in enumerate(services):
        spec = _merge(compose["services"][service], over.get(service))
        cpus = spec.get("cpuset")
        if not cpus:
            raise BackendError(f"{service}: the override gives no cpuset")
        with open(os.path.join(output_dir, service, "Dockerfile")) as fh:
            cut, files = split_dockerfile(fh.read())
        key = software_key(cut)
        image = load_image(images_dir, key)
        interfaces = []
        for j, (net, attach) in enumerate((spec.get("networks") or {}).items()):
            if net not in networks:
                raise BackendError(f"{service}: network {net} is not defined")
            address = ipaddress.ip_address((attach or {}).get("ipv4_address"))
            subnet = ipaddress.ip_network(networks[net]["subnet"])
            if address not in subnet:
                raise BackendError(f"{service}: {address} is outside {net} {subnet}")
            interfaces.append({"network": net, "bridge": networks[net]["bridge"],
                               "host_end": f"sv{index}i{j}", "name": f"eth{j}",
                               "address": str(address), "prefixlen": subnet.prefixlen,
                               "mtu": networks[net]["mtu"]})
        binds = [_bind_spec(v, empty_file, service) for v in spec.get("volumes") or []]
        node_files = []
        for f in files:
            src = os.path.join(output_dir, service, f["src"])
            mode = stat.S_IMODE(os.stat(src).st_mode) | (0o111 if f["chmod_x"] else 0)
            node_files.append({"src": src, "dst": f["dst"], "mode": f"{mode:04o}",
                               "copy": os.path.join(run_dir, "apptainer", "files", service,
                                                    f["src"])})
        env = {}
        for item in spec.get("environment") or []:
            k, sep, val = item.partition("=")
            if sep:
                env[k] = val
        hostname = spec.get("hostname")
        nodes.append({"service": service, "container": container, "cpus": str(cpus),
                      "hostname": hostname or hostname_source(),
                      "hostname_source": "override" if hostname else "random-like-docker",
                      "sysctls": sorted((spec.get("sysctls") or {}).items()),
                      "interfaces": interfaces, "binds": binds, "files": node_files,
                      "env": env, "unit": f"{unit_prefix}{service}",
                      "run_dir": os.path.join(state_dir, "run", service),
                      "log": os.path.join(run_dir, "apptainer", "logs", f"{service}.log"),
                      "image": {k: image[k] for k in ("software_key", "sif_sha256",
                                                      "tree_sha256", "sandbox", "versions")}})
    plan = {"schema": PLAN_SCHEMA, "unit_prefix": unit_prefix, "project_dir": project_dir,
            "run_dir": run_dir, "state_dir": state_dir, "empty_file": empty_file,
            "harness_cpus": harness_cpus, "apptainer": apptainer,
            "fabric": fabric, "networks": networks, "nodes": nodes}
    if isolation_mode != "systemd-scope":         # the default plan has no key, as before
        plan["isolation_mode"] = isolation_mode
    return plan


def isolation_mode(plan):
    return plan.get("isolation_mode", "systemd-scope")


def _prefix(plan, unit, cpu_weight=True):
    """The argv before the launch chain: the default user scope, or a Slurm job step."""
    if isolation_mode(plan) == "slurm-step":
        return ["srun", *SLURM_STEP_FLAGS, f"--job-name={unit}", "--"]
    weight = ["-p", f"CPUWeight={CPU_WEIGHT}"] if cpu_weight else []
    return ["systemd-run", "--user", "--scope", f"--unit={unit}", "--collect", *weight,
            "-p", f"TimeoutStopSec={STOP_TIMEOUT_S}", "--"]


def _sorted_binds(binds):
    """Parents before children (Docker mounts a volume's parent first): /vdf before
    /vdf/data/master.key."""
    return sorted(binds, key=lambda b: (len(os.path.normpath(b[1]).split(os.sep)), b[1]))


def launch_argv(plan, node, holder_pid):
    """The node's launch chain (module docstring), as an argv."""
    app = ["env", "-i", f"PATH={NODE_PATH}", "LANG=C.UTF-8", plan["apptainer"], "exec",
           "--contain", "--pid", "--ipc", "--cleanenv", "--no-home", "--pwd", "/"]
    for name, value in sorted(node["env"].items()):
        app += ["--env", f"{name}={value}"]
    app += ["--env", f"HOSTNAME={node['hostname']}"]
    binds = _sorted_binds(node["binds"])
    binds += [[f["copy"], f["dst"], "rw"] for f in node["files"]]
    binds.append([node["run_dir"], "/run", "rw"])
    for source, target, mode in binds:
        app += ["--bind", f"{source}:{target}:{mode}"]
    app += [node["image"]["sandbox"], "setarch", "x86_64", "-R", "/start.sh"]
    return [*_prefix(plan, node["unit"]),
            "taskset", "-c", node["cpus"], "numactl", "--membind=0",
            "nsenter", f"--target={holder_pid}", "--user", "--net", "--uts",
            "--preserve-credentials", "--", *app]


def fabric_argv(plan, plan_path):
    """The fabric holder: a user scope pinned to the harness cpus, a user namespace with the
    user as its root and its own network namespace, running ``fabric``. The default (unshare)
    maps one uid (P-3); the fakeroot fabric runs ``fabric`` unchanged in the fabric image, with
    the backend directory, the plan file and the state directory bound at their own paths."""
    fab = plan["fabric"]
    scope = [*_prefix(plan, fab["unit"], cpu_weight=False), "taskset", "-c", plan["harness_cpus"]]
    backend = os.path.abspath(__file__)
    if fab.get("method", "unshare") == "unshare":
        return [*scope, "unshare", "--user", "--map-root-user", "--net", "--mount", "--fork", "--",
                sys.executable, backend, "fabric", "--plan", plan_path, "--state", fab["state"]]
    if fab["method"] != "fakeroot":
        raise BackendError(f"fabric method {fab['method']!r} is not one of {FABRIC_METHODS}")
    lib = os.path.dirname(backend)
    _check_bind_path(plan_path)
    binds = [f"{lib}:{lib}:ro", f"{plan_path}:{plan_path}:ro",
             f"{plan['state_dir']}:{plan['state_dir']}:rw"]
    argv = [*scope, "env", f"APPTAINER_TMPDIR={fab['tmp']}", f"SINGULARITY_TMPDIR={fab['tmp']}",
            plan["apptainer"], "exec", *FAKEROOT_FABRIC_FLAGS]
    for bind in binds:
        argv += ["--bind", bind]
    return [*argv, fab["image"], "python3", backend, "fabric", "--plan", plan_path,
            "--state", fab["state"]]


# ------------------------------------------------------------------ the fakeroot fabric

def _check_bind_path(path):
    """A path bound at its own location: absolute, without the ':' and ',' of --bind's syntax."""
    if not os.path.isabs(path) or ":" in path or "," in path:
        raise BackendError(f"cannot bind {path!r} into the fabric image: it must be absolute and "
                           "hold no ':' or ','")


def subid_range(path, user, ident):
    """(start, count) of the one entry of ``user`` (by name, or by the numeric id ``ident``) in
    /etc/subuid or /etc/subgid. BackendError when the file is unreadable, or holds no entry,
    several entries or a malformed entry for the user."""
    try:
        with open(path) as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise BackendError(f"cannot read {path}: {exc.strerror or exc}")
    hits = []
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(":")
        if parts[0] not in (user, str(ident)):
            continue
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit() \
                or int(parts[2]) < 1:
            raise BackendError(f"{path}:{number}: malformed entry for {user}: {line!r}")
        hits.append((int(parts[1]), int(parts[2])))
    if len(hits) != 1:
        raise BackendError(f"{path} must hold exactly one entry for {user} (id {ident}), it "
                           f"holds {len(hits)}: the fakeroot fabric's id map is undefined")
    return hits[0]


def fakeroot_idmap(uid=None, gid=None, user=None, subuid=SUBUID_FILE, subgid=SUBGID_FILE):
    """P-3 for the fakeroot fabric: the exact id maps its user namespace must have,
    {"uid": [[0, uid, 1], [1, subuid start, count]], "gid": [[0, gid, 1], [1, subgid start,
    count]]}: namespace 0 is the user, 1.. the user's one subordinate range."""
    import pwd
    uid = os.getuid() if uid is None else uid
    gid = os.getgid() if gid is None else gid
    if user is None:
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            raise BackendError(f"uid {uid} has no passwd entry: its subordinate ids are unknown")
    us, uc = subid_range(subuid, user, uid)
    gs, gc = subid_range(subgid, user, uid)
    return {"uid": [[0, uid, 1], [1, us, uc]], "gid": [[0, gid, 1], [1, gs, gc]]}


def fabric_spec(method, image, state_dir, run_dir, unit_prefix, idmap_source):
    """The plan's fabric entry: unit, state file and log, and for the fakeroot method the image
    (path and sha256) and the id maps its namespace must have."""
    if method not in FABRIC_METHODS:
        raise BackendError(f"fabric method {method!r} is not one of {', '.join(FABRIC_METHODS)}")
    fabric = {"unit": f"{unit_prefix}fabric", "state": os.path.join(state_dir, "fabric.json"),
              "log": os.path.join(run_dir, "apptainer", "fabric.log")}
    if method == "unshare":
        if image:
            raise BackendError("a fabric image applies to the fakeroot fabric only")
        return fabric
    sandbox, record = load_fabric_sandbox(image)
    for path in (state_dir, os.path.dirname(os.path.abspath(__file__)), sandbox):
        _check_bind_path(path)
    fabric.update(method="fakeroot", image=sandbox, image_dir=os.path.abspath(image),
                  image_sha256=record["sif_sha256"], tree_sha256=record["tree_sha256"],
                  tmp=os.path.join(state_dir, FABRIC_TMP), idmap=idmap_source())
    return fabric


def load_fabric_sandbox(image_dir):
    """(sandbox path, record) of a fabric image directory: <dir>/sandbox, built by
    fabric-sandbox, whose tree digest must still be the one its record names. BackendError
    otherwise (a SIF alone is refused: it would be extracted to /tmp/rootfs-* on every run)."""
    if not image_dir or not os.path.isdir(image_dir):
        raise BackendError(f"the fakeroot fabric needs its fabric image directory (with sandbox/ "
                           f"and {FABRIC_SANDBOX_RECORD}), got {image_dir!r}")
    sandbox = os.path.join(os.path.abspath(image_dir), "sandbox")
    try:
        record = _load_json(os.path.join(image_dir, FABRIC_SANDBOX_RECORD))
    except (OSError, ValueError) as exc:
        raise BackendError(f"{image_dir}: no fabric sandbox record (run fabric-sandbox): {exc}")
    if record.get("schema") != FABRIC_SANDBOX_SCHEMA or not os.path.isdir(sandbox):
        raise BackendError(f"{image_dir}: {FABRIC_SANDBOX_RECORD} or sandbox/ is not a fabric "
                           f"sandbox (run fabric-sandbox)")
    got = tree_digest(sandbox)
    if got != record.get("tree_sha256"):
        raise BackendError(f"{sandbox}: tree digest {got} != recorded {record.get('tree_sha256')}")
    return sandbox, record


def fabric_sandbox_build(image_dir):
    """Build <dir>/sandbox once from <dir>/image.sif, without --fakeroot (every file is the
    user's: no subordinate owner, so neither the ownership check nor a removal needs fakeroot),
    with its own temporary directory; record <dir>/fabric-sandbox.json (the SIF's sha256 and the
    sandbox tree digest)."""
    d = os.path.abspath(image_dir)
    sif, sandbox = os.path.join(d, "image.sif"), os.path.join(d, "sandbox")
    if not os.path.isfile(sif):
        raise BackendError(f"{sif} does not exist")
    if os.path.exists(sandbox) or os.path.exists(os.path.join(d, FABRIC_SANDBOX_RECORD)):
        raise BackendError(f"{d} already holds a fabric sandbox: remove it first")
    app, tmp = _apptainer(), os.path.join(d, "sandbox-build-tmp")
    os.makedirs(tmp)
    env = dict(os.environ, APPTAINER_TMPDIR=tmp, SINGULARITY_TMPDIR=tmp)
    try:
        r = subprocess.run([app, "build", "--sandbox", sandbox, sif], capture_output=True,
                           text=True, env=env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if r.returncode != 0:
        raise BackendError(f"apptainer build --sandbox exited {r.returncode}: {r.stderr.strip()[-500:]}")
    foreign = subprocess.run(["find", sandbox, "!", "-user", str(os.getuid()), "-print", "-quit"],
                             capture_output=True, text=True)
    if foreign.stdout.strip():
        raise BackendError(f"{sandbox} holds a file of another owner: {foreign.stdout.strip()}")
    doc = {"schema": FABRIC_SANDBOX_SCHEMA, "sif_sha256": _sha256_file(sif),
           "tree_sha256": tree_digest(sandbox),
           "apptainer_version": subprocess.run([app, "version"], capture_output=True,
                                               text=True).stdout.strip(),
           "built_utc": utc_now()}
    _write_json(os.path.join(d, FABRIC_SANDBOX_RECORD), doc)
    return doc


def _id_lines(text):
    return [[int(x) for x in line.split()] for line in text.splitlines() if line.strip()]


def fabric_namespace_problems(plan, pid, proc_root="/proc"):
    """Why the fakeroot fabric process ``pid`` is not as P-3 requires: its uid_map and gid_map
    must be exactly the plan's (0 -> the user, 1.. -> the one subordinate range), and it must
    run as namespace uid and gid 0, i.e. as the user on the host (Uid and Gid of its status),
    so that everything it writes to the bound paths belongs to the user."""
    want = plan["fabric"]["idmap"]
    problems = []
    for kind in ("uid", "gid"):
        path = os.path.join(proc_root, str(pid), f"{kind}_map")
        text = _read(path)
        try:
            got = None if text is None else _id_lines(text)
        except ValueError:
            got = text
        if got != want[kind]:
            problems.append(f"{kind}_map of {pid} is {got!r}, not exactly {want[kind]} "
                            "(0 -> the user, 1.. -> the user's one subordinate range)")
    fields = {}
    for line in (_read(os.path.join(proc_root, str(pid), "status")) or "").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key] = value.split()
    for key, kind in (("Uid", "uid"), ("Gid", "gid")):
        own = want[kind][0][1]
        ids = fields.get(key)
        if not ids or any(x != str(own) for x in ids):
            problems.append(f"the fabric process {pid} runs with {key} {ids}, not namespace 0 "
                            f"(host {own})")
    return problems


def ownership_walk_roots(plan):
    """R1R-14: the trees a node could write in the fabric's namespace: the state directory
    (every node's /run) and every read-write bind source of every node. Under the checkout the
    results tree holds other runs, so there only this run's own directory is walked."""
    roots = [plan["state_dir"]]
    runs = set()
    for node in plan.get("nodes") or []:
        for source, _target, mode in node.get("binds") or []:
            if mode == "rw" and os.path.isdir(source):
                roots.append(source)
    if plan.get("run_dir"):              # the results run directory (a node's run_dir is its /run)
        runs.add(plan["run_dir"])
    return sorted(set(os.path.normpath(r) for r in roots)), sorted(runs)


def fabric_ownership_problems(plan, plan_path):
    """A3: after the run, every entry under the paths bound into the fakeroot fabric (the plan
    file, read-only, the state directory, which also holds every node's /run, and, R1R-14,
    every node's read-write bind source: the checkout, whose results tree is walked in this
    run's own directory only) must belong to the user: one owned by a subordinate uid or gid was
    written as another namespace id."""
    (_, _, _), (_, us, uc) = plan["fabric"]["idmap"]["uid"]
    (_, _, _), (_, gs, gc) = plan["fabric"]["idmap"]["gid"]
    problems = []
    tmp = plan["fabric"].get("tmp")
    if tmp and os.path.lexists(tmp):
        problems.append(f"{tmp}: the run's Apptainer tmp directory remains after the teardown")

    def check(path):
        try:
            st = os.lstat(path)
        except OSError as exc:
            problems.append(f"{path}: {exc.strerror or exc}")
            return
        if us <= st.st_uid < us + uc or gs <= st.st_gid < gs + gc:
            problems.append(f"{path}: owned by {st.st_uid}:{st.st_gid}, a subordinate id")

    check(plan_path)
    state = plan["state_dir"]
    if not os.path.isdir(state):
        problems.append(f"{state}: the state directory is missing")
        return problems
    import seed_arms                     # the results root: scripts/lib/results_layout.py
    layout = seed_arms.results_layout(None)
    roots, runs = ownership_walk_roots(plan)
    results = [os.path.join(r, layout.RESULTS_ROOT) for r in roots]
    walked = set()
    for root in roots:
        check(root)
        for dirpath, dirnames, filenames in os.walk(
                root, onerror=lambda exc: problems.append(f"{exc.filename}: {exc.strerror}")):
            here = os.path.normpath(dirpath)
            if here in walked:
                dirnames[:] = []
                continue
            walked.add(here)
            if here in results:          # other runs' trees: this run's own directory only
                dirnames[:] = []
                for run in runs:
                    if _under(run, [here]) and os.path.isdir(run):
                        for dp, dn, fn in os.walk(run):
                            for name in dn + fn:
                                check(os.path.join(dp, name))
                continue
            for name in dirnames + filenames:
                check(os.path.join(dirpath, name))
    return problems


# ------------------------------------------------------------------ fabric (root of U)

def _run(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise BackendError(f"{shlex.join(argv)} exited {r.returncode}: {r.stderr.strip()}")
    return r.stdout


def fabric(plan_path, state_path):
    """As root of the fabric's user namespace: the bridges, one network and UTS namespace per
    node (held by a sleeping process), its veths, addresses, MTUs, hostname and sysctls; then
    write ``state_path`` ({"holder": pid, "nodes": {service: holder pid}}) and wait for
    SIGTERM, which ends every holder."""
    plan = _load_json(plan_path)
    holders = {}

    def stop(_signum=None, _frame=None):
        for proc in holders.values():
            if proc.poll() is None:
                proc.terminate()
        for proc in holders.values():
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        _run(["ip", "link", "set", "lo", "up"])
        for net in sorted(plan["networks"].values(), key=lambda n: n["bridge"]):
            _run(["ip", "link", "add", net["bridge"], "type", "bridge"])
            _run(["ip", "link", "set", net["bridge"], "mtu", str(net["mtu"]), "up"])
        for node in plan["nodes"]:
            holders[node["service"]] = subprocess.Popen(
                ["unshare", "--net", "--uts", "--", "sleep", "infinity"],
                stdin=subprocess.DEVNULL)
        for node in plan["nodes"]:
            pid = str(holders[node["service"]].pid)
            enter = ["nsenter", f"--target={pid}", "--net", "--uts"]
            for _ in range(100):                # the holder has unshared before it sleeps
                if os.readlink(f"/proc/{pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                    break
                time.sleep(0.01)
            else:
                raise BackendError(f"{node['service']}: the node holder has no netns of its own")
            _run(enter + ["hostname", node["hostname"]])
            _run(enter + ["ip", "link", "set", "lo", "up"])
            for iface in node["interfaces"]:
                _run(["ip", "link", "add", iface["host_end"], "mtu", str(iface["mtu"]), "type",
                      "veth", "peer", "name", iface["name"], "mtu", str(iface["mtu"]),
                      "netns", pid])
                _run(["ip", "link", "set", iface["host_end"], "master", iface["bridge"], "up"])
                _run(enter + ["ip", "addr", "add", f"{iface['address']}/{iface['prefixlen']}",
                              "dev", iface["name"]])
                _run(enter + ["ip", "link", "set", iface["name"], "up"])
            for name, value in node["sysctls"]:
                _run(enter + ["sysctl", "-q", "-w", f"{name}={value}"])
        firewall = subprocess.run(["iptables", "-S"], capture_output=True, text=True)
        _write_json(state_path, {"holder": os.getpid(), "utc": utc_now(),
                                 "nodes": {s: p.pid for s, p in holders.items()},
                                 "iptables_S": firewall.stdout.splitlines()
                                 if firewall.returncode == 0 else None})
    except (BackendError, OSError) as exc:
        print(f"FATAL: fabric: {exc}", file=sys.stderr, flush=True)
        stop()
    while True:
        signal.pause()


# ------------------------------------------------------------------ up, down and records

def _systemctl(*args):
    return subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True)


def unit_cgroup(unit):
    """systemd's ControlGroup of an active user unit, or None."""
    r = _systemctl("show", "-p", "ActiveState", "-p", "ControlGroup", f"{unit}.scope")
    props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    if props.get("ActiveState") != "active" or not props.get("ControlGroup"):
        return None
    return props["ControlGroup"]


def run_units(prefix):
    """Every user unit (any state) whose name starts with ``prefix``."""
    r = _systemctl("list-units", "--all", "--plain", "--no-legend", f"{prefix}*")
    return sorted(line.split()[0] for line in r.stdout.splitlines() if line.strip())


def _prepare_node(plan, node):
    for f in node["files"]:
        os.makedirs(os.path.dirname(f["copy"]), exist_ok=True)
        shutil.copyfile(f["src"], f["copy"])
        os.chmod(f["copy"], int(f["mode"], 8))
    os.makedirs(node["run_dir"], exist_ok=True)
    os.makedirs(os.path.dirname(node["log"]), exist_ok=True)


def up(plan_path, timeout=60.0):
    """Start the fabric scope, wait for its state, then start every node's scope; return
    {service: ControlGroup}. The launch argvs go to <run>/apptainer/launch/<service>.cmd."""
    plan = _load_json(plan_path)
    where = Placement(plan)
    if where.existing():
        raise BackendError(f"{where.kind} of this run already exist: {where.existing()}")
    os.makedirs(plan["state_dir"], exist_ok=True)
    if plan["fabric"].get("tmp"):
        os.makedirs(plan["fabric"]["tmp"], exist_ok=True)
    os.makedirs(os.path.dirname(plan["fabric"]["log"]), exist_ok=True)
    with open(plan["empty_file"], "w"):
        pass
    os.chmod(plan["empty_file"], 0o444)
    launch_dir = os.path.join(plan["run_dir"], "apptainer", "launch")
    os.makedirs(launch_dir, exist_ok=True)
    argv = fabric_argv(plan, os.path.abspath(plan_path))
    with open(os.path.join(launch_dir, "fabric.cmd"), "w") as fh:
        fh.write(shlex.join(argv) + "\n")
    with open(plan["fabric"]["log"], "w") as log:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                         start_new_session=True)
    deadline = time.monotonic() + timeout
    while not os.path.exists(plan["fabric"]["state"]):
        if time.monotonic() > deadline:
            raise BackendError(f"the fabric wrote no state within {timeout:.0f}s "
                               f"(see {plan['fabric']['log']})")
        time.sleep(0.1)
    state = _load_json(plan["fabric"]["state"])
    if plan["fabric"].get("method") == "fakeroot":
        problems = fabric_namespace_problems(plan, state["holder"])
        if problems:
            raise BackendError("the fakeroot fabric's user namespace: " + "; ".join(problems))
    for node in plan["nodes"]:
        _prepare_node(plan, node)
        argv = launch_argv(plan, node, state["nodes"][node["service"]])
        with open(os.path.join(launch_dir, f"{node['service']}.cmd"), "w") as fh:
            fh.write(shlex.join(argv) + "\n")
        with open(node["log"], "w") as log:
            subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=subprocess.STDOUT, start_new_session=True)
    cgroups, steps = {}, {}
    for node in plan["nodes"]:
        while (found := where.locate(node["unit"]))[0] is None:
            if time.monotonic() > deadline:
                raise BackendError(f"{where.describe(node['unit'])} is not active within "
                                   f"{timeout:.0f}s (see {node['log']})")
            time.sleep(0.1)
        cgroups[node["container"]], steps[node["container"]] = found
    state["cgroups"] = cgroups
    state["fabric_cgroup"], fabric_step = where.locate(plan["fabric"]["unit"])
    if isolation_mode(plan) == "slurm-step":     # the default up.json is unchanged
        state["steps"], state["fabric_step"] = steps, fabric_step
    _write_json(os.path.join(plan["run_dir"], "apptainer", "up.json"), state)
    return cgroups


def down(plan_path, timeout=STOP_TIMEOUT_S + 30):
    """Stop every node scope (SIGTERM, SIGKILL after TimeoutStopSec), then the fabric scope;
    return the units of the run that still exist afterwards (none expected)."""
    plan = _load_json(plan_path)
    if isolation_mode(plan) == "slurm-step":
        return Placement(plan).stop(timeout)
    nodes = [f"{n['unit']}.scope" for n in plan["nodes"]]
    _systemctl("stop", *nodes)
    _systemctl("stop", f"{plan['fabric']['unit']}.scope")
    deadline = time.monotonic() + timeout
    while (left := run_units(plan["unit_prefix"])) and time.monotonic() < deadline:
        time.sleep(0.5)
    return left


# ------------------------------------------------------------------ slurm-step placement

def _slurm_job():
    job = os.environ.get("SLURM_JOB_ID", "")
    if not job.isdigit():
        raise BackendError("slurm-step: SLURM_JOB_ID is not set: run inside the Slurm allocation")
    return job


def run_steps(prefix, job, runner=subprocess.run):
    """[(step id, step name)] of the job's steps whose name starts with ``prefix``."""
    r = runner(["squeue", "--steps", "--noheader", f"--jobs={job}", "--format=%i|%j"],
               capture_output=True, text=True)
    if r.returncode != 0:
        raise BackendError(f"squeue --steps --jobs={job} exited {r.returncode}: "
                           f"{(r.stderr or '').strip()}")
    out = []
    for line in r.stdout.splitlines():
        sid, sep, name = line.strip().partition("|")
        if sep and name.startswith(prefix):
            out.append((sid, name))
    return sorted(out)


def job_cgroup(proc_self_cgroup="/proc/self/cgroup"):
    """The job's cgroup (relative to the cgroup2 mount) from this process's own membership:
    the path up to job_<J>; never a hard-coded slice name."""
    rel = next((line[3:] for line in (_read(proc_self_cgroup) or "").splitlines()
                if line.startswith("0::")), "")
    match = re.match(r"^(/.*?/job_\d+)(?:/|$)", rel)
    if not match:
        raise BackendError(f"not inside a Slurm job's cgroup ({proc_self_cgroup}: {rel!r})")
    return match.group(1)


def step_cgroup(job_cg, step_id, cgroup_fs=CGROUP_FS):
    """The step's one task cgroup with processes (job_<J>/step_<S>/user/task_*; Slurm names it
    task_0 or task_special), relative to the cgroup2 mount; None while it has none."""
    sid = step_id.rpartition(".")[2]
    base = os.path.join(cgroup_fs + job_cg, f"step_{sid}", "user")
    try:
        names = sorted(n for n in os.listdir(base) if n.startswith("task_"))
    except OSError:
        return None
    live = [n for n in names if (_read(os.path.join(base, n, "cgroup.procs")) or "").strip()]
    if len(live) > 1:
        raise BackendError(f"step {step_id} has {len(live)} task cgroups with processes: {live}")
    return f"{job_cg}/step_{sid}/user/{live[0]}" if live else None


class Placement:
    """Where the run's units live: systemd user scopes (the default) or Slurm job steps."""

    def __init__(self, plan, runner=subprocess.run, cgroup_fs=CGROUP_FS,
                 proc_self_cgroup="/proc/self/cgroup"):
        self.plan, self.prefix = plan, plan["unit_prefix"]
        self.step_mode = isolation_mode(plan) == "slurm-step"
        self.kind = "steps" if self.step_mode else "units"
        self.runner, self.cgroup_fs = runner, cgroup_fs
        if self.step_mode:
            self.job = _slurm_job()
            self.job_cg = job_cgroup(proc_self_cgroup)

    def steps(self):
        return run_steps(self.prefix, self.job, self.runner)

    def existing(self):
        return [name for _, name in self.steps()] if self.step_mode else run_units(self.prefix)

    def describe(self, unit):
        return f"the Slurm step {unit}" if self.step_mode else f"{unit}.scope"

    def locate(self, unit):
        """(cgroup, step id or None) of an active unit, (None, None) while it is not."""
        if not self.step_mode:
            return unit_cgroup(unit), None
        step = {name: sid for sid, name in self.steps()}.get(unit)
        if step is None:
            return None, None
        cg = step_cgroup(self.job_cg, step, self.cgroup_fs)
        return (cg, step) if cg else (None, None)

    def stop(self, timeout, sleep=time.sleep, clock=time.monotonic):
        """scancel every node step (SIGTERM, then SIGKILL after Slurm's KillWait), wait for
        them, then the fabric's; return the names of this run's steps that remain."""
        deadline = clock() + timeout
        nodes = {n["unit"] for n in self.plan["nodes"]}
        for group in (nodes, {self.plan["fabric"]["unit"]}):
            for sid, name in self.steps():
                if name in group:
                    self.runner(["scancel", "--quiet", sid], capture_output=True, text=True)
            while any(name in group for _, name in self.steps()) and clock() < deadline:
                sleep(0.5)
        return [name for _, name in self.steps()]


def cleanup_fabric_tmp(plan):
    """down, fakeroot fabric: remove the run's own Apptainer tmp directory; through the fabric
    sandbox under --fakeroot when an entry belongs to a subordinate id. Problems, if any."""
    tmp = plan["fabric"].get("tmp")
    if not tmp or not os.path.lexists(tmp):
        return []
    try:
        shutil.rmtree(tmp)
    except OSError:
        parent = os.path.dirname(tmp)
        subprocess.run([plan["apptainer"], "exec", "--fakeroot", "--contain", "--no-home",
                        "--cleanenv", "--bind", f"{parent}:{parent}:rw", plan["fabric"]["image"],
                        "rm", "-rf", tmp], capture_output=True, text=True)
    return [f"{tmp}: the run's Apptainer tmp directory could not be removed"] \
        if os.path.lexists(tmp) else []


def stale_rootfs(dirs, uid=None):
    """The user's Apptainer temporary sandboxes (rootfs-*) left in ``dirs``."""
    uid = os.getuid() if uid is None else uid
    found = set()
    for d in dirs:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            path = os.path.join(d, name)
            try:
                if name.startswith("rootfs-") and os.lstat(path).st_uid == uid:
                    found.add(os.path.realpath(path))
            except OSError:
                continue
    return sorted(found)


def stale_run_states(state_root, uid=None):
    """Owner decision 1: run state directories left under ``state_root`` (a run removes its own
    after the teardown, so any one left there belongs to a cut run)."""
    uid = os.getuid() if uid is None else uid
    try:
        names = sorted(os.listdir(state_root))
    except OSError:
        return []
    out = []
    for name in names:
        path = os.path.join(state_root, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode) and st.st_uid == uid:
            out.append(path)
    return out


def remove_tree(path, apptainer, sandbox):
    """Remove ``path``; through the fabric sandbox under --fakeroot when an entry belongs to a
    subordinate id. Problems, if any (never a silent leftover)."""
    if not os.path.lexists(path):
        return []
    try:
        shutil.rmtree(path)
    except OSError:
        parent = os.path.dirname(path)
        if not sandbox:
            return [f"{path}: cannot be removed and no fabric sandbox is given"]
        subprocess.run([apptainer, "exec", "--fakeroot", "--contain", "--no-home", "--cleanenv",
                        "--bind", f"{parent}:{parent}:rw", sandbox, "rm", "-rf", path],
                       capture_output=True, text=True)
    return [f"{path}: could not be removed"] if os.path.lexists(path) else []


RUN_NAME_RE = re.compile(r"^\d{8}T\d{6}Z_r\d+$")


def remove_stale_state(path, state_root, apptainer, sandbox):
    """Remove one cut run's state directory: only a direct child of ``state_root`` named like a
    run (<stamp>_r<idx>)."""
    path, root = os.path.abspath(path), os.path.abspath(state_root)
    if os.path.dirname(path) != root or not RUN_NAME_RE.match(os.path.basename(path)):
        return [f"{path} is not a run state directory directly under {root}"]
    return remove_tree(path, apptainer, sandbox)


def _cpu_topology(cpu, sys_root):
    base = os.path.join(sys_root, "devices", "system", "cpu", f"cpu{cpu}")
    sib = parse_cpu_list((_read(os.path.join(base, "topology", "thread_siblings_list"))
                          or "").strip())
    try:
        nodes = [int(n[4:]) for n in os.listdir(base) if re.fullmatch(r"node\d+", n)]
    except OSError:
        nodes = []
    return {"cpu": cpu, "siblings": sib,
            "core_id": (_read(os.path.join(base, "topology", "core_id")) or "").strip() or None,
            "package": (_read(os.path.join(base, "topology", "physical_package_id"))
                        or "").strip() or None,
            "numa_node": nodes[0] if len(nodes) == 1 else None}


def check_allocation(map_cpus, allowed, sys_root="/sys"):
    """Plan §8 and the owner's SMT policy (2026-11-03), before anything starts: every cpu of the
    map lies in the allocation's affinity, is the primary (lowest) thread of its core, whose
    siblings are all allocated and none of them a map cpu, is not cpu 0 (left to the system)
    and is on NUMA node 0 (numactl --membind=0). Problems, if any."""
    map_cpus, allowed, problems = set(map_cpus), set(allowed), []
    for c in sorted(map_cpus):
        t = _cpu_topology(c, sys_root)
        sib = set(t["siblings"])
        if c not in allowed:
            problems.append(f"cpu {c} is outside the allocation's affinity")
        if c == 0:
            problems.append("cpu 0 is left to the system")
        if not sib or c != min(sib):
            problems.append(f"cpu {c} is not the primary thread of its core (siblings "
                            f"{sorted(sib)}): primary threads only")
        if not sib <= allowed:
            problems.append(f"cpu {c}: siblings {sorted(sib - allowed)} are not allocated")
        if (sib - {c}) & map_cpus:
            problems.append(f"cpu {c}: its sibling {sorted((sib - {c}) & map_cpus)} is a map cpu")
        if t["numa_node"] != 0:
            problems.append(f"cpu {c} is on NUMA node {t['numa_node']}, not 0")
    return problems


def cotenancy(job=None, node=None, proc_root="/proc", runner=subprocess.run, now=None):
    """Report only (owner, 2026-11-03): the node's Slurm jobs, its allocation and load, and the
    other users' process counts, at one instant."""
    job = job or _slurm_job()
    node = node or socket.gethostname().split(".")[0]
    sq = runner(["squeue", "-h", "-w", node, "-o", "%i|%u|%C|%b|%T"], capture_output=True,
                text=True)
    jobs = [dict(zip(("job", "user", "cpus", "tres_per_node", "state"), line.split("|")))
            for line in sq.stdout.splitlines() if line.count("|") == 4]
    nd = runner(["scontrol", "show", "node", node], capture_output=True, text=True).stdout
    fields = dict(re.findall(r"\b(CPUAlloc|CPULoad|AllocMem|State|AllocTRES)=(\S*)", nd))
    users, own = {}, os.getuid()
    for pid in os.listdir(proc_root):
        if pid.isdigit():
            for line in (_read(os.path.join(proc_root, pid, "status")) or "").splitlines():
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    if uid != own:
                        users[uid] = users.get(uid, 0) + 1
                    break
    return {"utc": now or utc_now(), "job": job, "node": node, "jobs": jobs,
            "other_jobs": sorted(j["job"] for j in jobs if j["job"] != job),
            "node_fields": fields, "other_user_processes": sum(users.values()),
            "other_users": {str(k): v for k, v in sorted(users.items())},
            "squeue_rc": sq.returncode}


def _tree_mib(path):
    total = 0
    for dirpath, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return total / 2 ** 20


def free_space(paths, floor_mib, experiment_dir=None):
    """The free-space guard (owner, 2026-11-03): ({path: free MiB}, threshold MiB, problems).
    The threshold is max(floor_mib, 3 x the largest run directory (one with a run_manifest.txt)
    under ``experiment_dir``)."""
    largest = 0.0
    if experiment_dir and os.path.isdir(experiment_dir):
        for dirpath, dirs, files in os.walk(experiment_dir):
            if "run_manifest.txt" in files:
                largest = max(largest, _tree_mib(dirpath))
                dirs[:] = []
    threshold = max(float(floor_mib), 3 * largest)
    free, problems = {}, []
    for path in paths:
        st = os.statvfs(path)
        free[path] = st.f_bavail * st.f_frsize / 2 ** 20
        if free[path] < threshold:
            problems.append(f"{path}: {free[path]:.0f} MiB free < {threshold:.0f} MiB")
    return free, threshold, problems


CGROUP_LIMIT_FILES = ("cpu.weight", "cpu.max", "memory.max")


def cgroup_levels(cg, cgroup_fs=CGROUP_FS):
    """[{file: value or None}] of ``cg`` (relative to the cgroup2 mount) and of every ancestor up
    to the root, leaf first, without the paths (R1-5; in_node._cgroup_path reads the same)."""
    out, d = [], cg
    while True:
        base = cgroup_fs + d if d not in ("/", "") else cgroup_fs
        out.append({f: (_read(os.path.join(base, f)) or "").strip() or None
                    for f in CGROUP_LIMIT_FILES})
        if d in ("/", ""):
            return out
        d = os.path.dirname(d)


def cgroup_limit_problems(levels):
    """R1-5 (the B4 rule of in_node.isolation_problems, applied to runs): why a node's cgroup
    levels limit it: unread levels, a cpu.max quota at any level, a cpu.weight other than
    CPU_WEIGHT at any level that has the file, or no cpu.weight at the leaf (the cpu controller
    off)."""
    if not isinstance(levels, list) or not levels or not all(isinstance(x, dict) for x in levels):
        return ["the cgroup levels were not read"]
    out = []
    leaf_cpu = levels[0].get("cpu.weight") is not None
    for depth, level in enumerate(levels):
        root = depth == len(levels) - 1
        cpu_max = level.get("cpu.max")
        if cpu_max is not None and (not isinstance(cpu_max, str) or not cpu_max.split()):
            out.append(f"level {depth}: cpu.max {cpu_max!r} is malformed")      # R1R-12
        elif cpu_max is not None and cpu_max.split()[0] != "max":
            out.append(f"level {depth}: cpu.max {cpu_max!r} is a quota")
        weight = level.get("cpu.weight")
        if weight is not None and not isinstance(weight, str):
            out.append(f"level {depth}: cpu.weight {weight!r} is malformed")
        elif weight is not None and weight != str(CPU_WEIGHT):
            out.append(f"level {depth}: cpu.weight {weight!r} is not {CPU_WEIGHT}")
        # R1R-12: with the cpu controller on at the leaf, every non-root level has both files;
        # one that was not read is not "no limit"
        if leaf_cpu and not root and (cpu_max is None or weight is None):
            out.append(f"level {depth}: cpu.max or cpu.weight was not read")
    if not leaf_cpu:
        out.append("the leaf has no cpu.weight (the cpu controller is off)")
    return out


def _derived_limits(levels_by_node):
    """(cpu_limit, memory_limit) from what was read: "none" when no node has a quota or a
    memory bound at any level, "unread" when a node's levels were not read, else the values."""
    if not levels_by_node or any(v is None for v in levels_by_node.values()):
        return "unread", "unread"
    quotas = sorted({str(lv["cpu.max"]) for lvs in levels_by_node.values() for lv in lvs
                     if lv.get("cpu.max") and (str(lv["cpu.max"]).split() or [""])[0] != "max"})
    mems = sorted({str(lv["memory.max"]) for lvs in levels_by_node.values() for lv in lvs
                   if lv.get("memory.max") and lv["memory.max"] != "max"})
    return ("none" if not quotas else "quota:" + "|".join(quotas),
            "none" if not mems else "max:" + "|".join(mems))


def isolation_lines(plan, allowed, map_cpus, up_state, sys_root="/sys", runner=subprocess.run,
                    cgroup_fs=CGROUP_FS, proc_self_cgroup="/proc/self/cgroup", *, layout_cpus):
    """Plan §9's metadata of a slurm-step run (after up), with isolation_signature: the sha256
    of the isolation policy without ids and paths. Two runs used equivalent isolation and
    pinning when their isolation_mode, isolation_signature and cpu_map_sha256 are equal.
    Fix round 2 (R1R-2): the policy's cpu_layout is that of ``layout_cpus``, every cpu of the
    map at every k (campaign_runner.all_map_cpus), so runs at different k of one manifest have
    one signature; the run's own ``map_cpus`` (bound by cpu_map.<role>) must lie in it."""
    outside = sorted(set(map_cpus) - set(layout_cpus))
    if outside:
        raise BackendError(f"isolation-lines: the run's map cpus {outside} are not cpus of the "
                           f"map at any k ({','.join(map(str, sorted(set(layout_cpus))))})")
    job = _slurm_job()
    show = runner(["scontrol", "-d", "show", "job", job], capture_output=True, text=True).stdout
    cfg = runner(["scontrol", "show", "config"], capture_output=True, text=True).stdout
    killwait = (re.search(r"^KillWait\s*=\s*(\d+)", cfg, re.M) or [None, "unknown"])[1]
    job_cg = job_cgroup(proc_self_cgroup)
    jread = lambda f: ((_read(os.path.join(cgroup_fs + job_cg, f)) or "").strip() or None)
    layout = [_cpu_topology(c, sys_root) for c in sorted(set(layout_cpus))]
    fab = plan["fabric"]
    # R1-5: every node step's cgroup and its ancestors, read (not stated)
    node_cg, node_levels = {}, {}
    for c, sid in sorted(up_state["steps"].items()):
        try:
            cg = step_cgroup(job_cg, sid, cgroup_fs) if job_cg else None
        except BackendError:
            cg = None
        node_cg[c] = cg
        node_levels[c] = cgroup_levels(cg, cgroup_fs) if cg else None
    cpu_limit, memory_limit = _derived_limits(node_levels)
    policy = {"isolation_mode": "slurm-step", "measurement": "cgroup-v2:slurm-step-task-leaf",
              "pids_source": "cgroup.threads",
              "cleanup": f"scancel-step;killwait={killwait};job-end-proctrack",
              # R1-2 (owner, 2026-11-04) as a policy (R1R-12): the siblings are allocated and are
              # measured wherever the runner (gate, watcher) or V-4 measures; whether this run
              # was is isolation.sibling_coverage (outside the signature)
              "sibling_policy": "primary-threads-only;siblings-allocated;"
                                "siblings-measured-where-gate-watcher-v4-run;cpu0-reserved",
              "membind": "numactl --membind=0", "cpu_limit": cpu_limit,
              "memory_limit": memory_limit,
              "node_cgroup_limits": sorted(json.dumps(v, sort_keys=True)
                                           for v in node_levels.values()),
              "exclusive": "1" if "OverSubscribe=NO" in show else "0",
              "fabric_method": fab.get("method", "unshare"),
              "fabric_tree_sha256": fab.get("tree_sha256"),
              "cpu_layout": layout}
    signature = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
    srun = runner(["srun", "--version"], capture_output=True, text=True).stdout.strip()
    app = runner([plan["apptainer"], "version"], capture_output=True, text=True).stdout.strip()
    # fix round 2 (R1R-3): isolation_mode is the driver's, written right after the render
    lines = [("isolation.systemd_run_used", "0"),
             ("isolation.slurm_job_id", job),
             ("isolation.slurm_alloc", " ".join(re.findall(r"(?:CPU_IDs|AllocTRES|OverSubscribe)=\S+",
                                                           show))),
             ("isolation.exclusive", policy["exclusive"]),
             ("isolation.allocation_affinity", ",".join(map(str, sorted(set(allowed))))),
             ("isolation.job_cgroup", job_cg),
             ("isolation.job_cpuset_effective", jread("cpuset.cpus.effective")),
             ("isolation.job_cpu_max", jread("cpu.max")),
             ("isolation.job_memory_max", jread("memory.max"))]
    lines += [(f"isolation.node.{c}.slurm_step", s) for c, s in sorted(up_state["steps"].items())]
    for c in sorted(node_cg):
        lines += [(f"isolation.node.{c}.cgroup", node_cg[c] or "unread"),
                  (f"isolation.node.{c}.cgroup_limits",
                   json.dumps(node_levels[c], sort_keys=True, separators=(",", ":"))
                   if node_levels[c] is not None else "unread")]
    lines += [("isolation.fabric_slurm_step", up_state.get("fabric_step")),
              ("isolation.cpu_layout", json.dumps(layout, sort_keys=True, separators=(",", ":"))),
              *[(f"isolation.{k}", policy[k]) for k in ("sibling_policy", "membind", "cpu_limit",
                                                       "memory_limit", "measurement",
                                                       "pids_source", "cleanup")],
              ("isolation.slurm_version", srun), ("isolation.apptainer_version", app),
              ("isolation_signature", signature)]
    return lines


def host_name(container):
    """The host of a seedemu host container (as<asn>h-<host>-<ip>), else None: the name the
    calibration check gives its nodes."""
    match = SEED_NAME_RE.match(container)
    return match.group(3) if match and match.group(2) == "h" else None


# keys the render records too (a manifest v13 pin, seed_arms.V13_PINS): the plan's line is not
# written a second time when run_manifest.txt already has the same line
RENDER_PINNED_KEYS = ("fabric_method",)


def recorded_pins(manifest_path):
    """The RENDER_PINNED_KEYS lines run_manifest.txt already has, as (key, value) pairs."""
    pairs = set()
    with open(manifest_path) as fh:
        for line in fh:
            key, sep, value = line.rstrip("\n").partition("=")
            if sep and key in RENDER_PINNED_KEYS:
                pairs.add((key, value))
    return pairs


def manifest_lines(plan, up_state=None, recorded=()):
    """container.<name>.id (the scope unit) and .image (the SIF's sha256), image.<name>.* (the
    software key and the sandbox tree digest), the runtime, sorted by container name.

    ``recorded``: the (key, value) pairs of RENDER_PINNED_KEYS that run_manifest.txt already
    holds (recorded_pins). Such a pair is not returned again: under manifest v13 the render
    writes fabric_method as a pin, and the same line a second time made every run VOID
    MANIFEST_DUPLICATE_KEY (smoke job 660, 2026-11-12). A pinned key whose recorded value is
    not the plan's is returned: the manifest then has both values and the run is VOID."""
    return [pair for pair in _manifest_lines(plan, up_state) if pair not in set(recorded)]


def _manifest_lines(plan, up_state):
    out = [("execution_runtime", "apptainer"), ("apptainer_path", plan["apptainer"])]
    fab = plan["fabric"]
    if fab.get("method") == "fakeroot":
        out += [("fabric_method", "fakeroot"), ("fabric_image", fab["image_dir"]),
                ("fabric_image_sha256", fab["image_sha256"]),
                ("fabric_tree_sha256", fab["tree_sha256"])]
        out += [(f"fabric_{kind}_map", ";".join(" ".join(map(str, r)) for r in fab["idmap"][kind]))
                for kind in ("uid", "gid")]
    steps = (up_state or {}).get("steps") or {}
    for node in sorted(plan["nodes"], key=lambda n: n["container"]):
        c, img = node["container"], node["image"]
        cid = f"{node['unit']}@slurm-step-{steps[c]}" if isolation_mode(plan) == "slurm-step" \
            else f"{node['unit']}.scope"
        out += [(f"container.{c}.id", cid),
                (f"container.{c}.image", f"sha256:{img['sif_sha256']}"),
                (f"image.{c}.software_key", img["software_key"]),
                (f"image.{c}.tree_sha256", img["tree_sha256"]),
                (f"apptainer.{c}.hostname", node["hostname"])]
    return out


# ------------------------------------------------------------------ host records

def _hex_ip(ip):
    """/proc/net/tcp's little-endian hex of an IPv4 address."""
    return "".join(f"{b:02X}" for b in reversed(ipaddress.ip_address(ip).packed))


def mirror_ip(host=None):
    """The IPv4 address of the sync host (APPTAINER_SYNC_HOST), or None when it is not
    configured. BackendError when a configured name does not resolve: the check cannot run."""
    host = MIRROR_HOST if host is None else host
    if host in ("", SYNC_HOST_UNSET):
        return None
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError as exc:
        raise BackendError(f"APPTAINER_SYNC_HOST {host!r} does not resolve: {exc}") from exc


def linger_state(user=None):
    """logind's Linger of the user ("yes" or "no": whether the user manager, and so every node
    scope, outlives the user's last session), or None when loginctl cannot say."""
    try:
        import pwd
        user = user or pwd.getpwuid(os.getuid()).pw_name
        r = subprocess.run(["loginctl", "show-user", user, "-p", "Linger", "--value"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, KeyError, subprocess.TimeoutExpired):
        return None
    value = r.stdout.strip()
    return value if r.returncode == 0 and value in ("yes", "no") else None


def _read(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return None


def cpufreq_state(sys_root="/sys", cpus=()):
    """The frequency policy the owner's mandate (2026-10-30, §8 items 6-8) records: the
    scaling governor and driver of every online cpu (one value each when all agree, else
    None, the values listed beside), the boost switch, and ``cpus``' scaling_cur_freq (kHz,
    None when unreadable). Read-only sysfs files; nothing needs root."""
    base = os.path.join(sys_root, "devices", "system", "cpu")
    try:
        names = [n for n in os.listdir(base) if re.fullmatch(r"cpu\d+", n)]
    except OSError:
        names = []
    values = {"governor": set(), "driver": set()}
    for name in names:
        for key, leaf in (("governor", "scaling_governor"), ("driver", "scaling_driver")):
            text = _read(os.path.join(base, name, "cpufreq", leaf))
            if text is not None:
                values[key].add(text.strip())
    freqs, nodes = {}, {}
    for cpu in sorted(cpus):
        text = _read(os.path.join(base, f"cpu{cpu}", "cpufreq", "scaling_cur_freq"))
        freqs[str(cpu)] = int(text) if text is not None and text.strip().isdigit() else None
        try:
            links = [n for n in os.listdir(os.path.join(base, f"cpu{cpu}"))
                     if re.fullmatch(r"node\d+", n)]
        except OSError:
            links = []
        nodes[str(cpu)] = int(links[0][4:]) if len(links) == 1 else None
    boost = _read(os.path.join(base, "cpufreq", "boost"))
    one = {k: next(iter(v)) if len(v) == 1 else None for k, v in values.items()}
    doc = {"governor": one["governor"], "governor_values": sorted(values["governor"]),
           "cpufreq_driver": one["driver"], "cpufreq_driver_values": sorted(values["driver"]),
           "boost": boost.strip() if boost is not None else None, "cpu_freq_khz": freqs,
           "cpu_numa_node": nodes}
    absent = cpufreq_interface_absent(sys_root)
    if absent:                         # owner decision 2; a host with cpufreq is unchanged
        doc.update(governor=NOT_EXPOSED, cpufreq_driver=NOT_EXPOSED, boost=NOT_EXPOSED,
                   cpufreq_interface="absent", cpufreq_evidence=absent)
    return doc


def cpufreq_interface_absent(sys_root="/sys"):
    """The evidence (a sentence) that the host exposes no cpufreq sysfs interface, checked now:
    no cpu*/cpufreq directory, no cpufreq/policy* and no cpufreq/boost; None when it exposes
    one. Owner decision 2: only this evidence lets a field read "not exposed by host"."""
    base = os.path.join(sys_root, "devices", "system", "cpu")
    try:
        names = os.listdir(base)
    except OSError:
        return None                    # no cpu directory at all: not evidence of anything
    cpus = [n for n in names if re.fullmatch(r"cpu\d+", n)]
    if not cpus or any(os.path.isdir(os.path.join(base, n, "cpufreq")) for n in cpus):
        return None                    # no cpus listed, or one exposes cpufreq
    try:
        common = os.listdir(os.path.join(base, "cpufreq"))
    except OSError:
        common = []
    if "boost" in common or any(n.startswith("policy") for n in common):
        return None
    return (f"no {base}/cpu*/cpufreq directory and no {base}/cpufreq/policy* or "
            f"{base}/cpufreq/boost")


def cpuinfo_mhz(proc_root="/proc"):
    """{cpu: float} of /proc/cpuinfo's "cpu MHz" lines (report only)."""
    out, cpu = {}, None
    for line in (_read(os.path.join(proc_root, "cpuinfo")) or "").splitlines():
        key, _, value = line.partition(":")
        key = key.strip()
        if key == "processor" and value.strip().isdigit():
            cpu = int(value)
        elif key == "cpu MHz" and cpu is not None:
            try:
                out[cpu] = float(value)
            except ValueError:
                pass
    return out


def cpu_mhz_sample(cpus, out, interval=10.0, proc_root="/proc", stop=None, sleep=time.sleep):
    """Owner decision 2: the effective-frequency evidence of a run, report only: every
    ``interval`` seconds each of ``cpus``' cpu MHz, appended to the CSV ``out`` until ``stop``
    (a callable) is true or SIGTERM arrives; a stop ends the wait within 0.5 s and is followed
    by one last sample."""
    stopping = []
    if stop is None:
        signal.signal(signal.SIGTERM, lambda *_a: stopping.append(1))
        stop = lambda: bool(stopping)
    with open(out, "w") as fh:
        fh.write("tick,utc,cpu,mhz\n")
        tick, final = 0, False
        while True:
            tick += 1
            mhz = cpuinfo_mhz(proc_root)
            now = utc_now()
            for cpu in sorted(cpus):
                fh.write(f"{tick},{now},{cpu},{mhz.get(cpu, '')}\n")
            fh.flush()
            if final:
                break
            waited = 0.0
            while waited < interval and not stop():      # a stop ends the wait within 0.5 s
                step = min(0.5, interval - waited)
                sleep(step)
                waited += step
            final = stop()             # then one last sample: the "end" sample is the stop's
    return tick


def cpu_mhz_summary(path):
    """[(key, value)]: cpu_mhz.<start|middle|end>.<cpu> from the first, the middle and the last
    tick of a cpu-mhz-sample CSV, and cpu_mhz.ticks."""
    ticks = {}
    with open(path) as fh:
        next(fh, None)
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) == 4:
                ticks.setdefault(int(parts[0]), {})[parts[2]] = parts[3]
    order = sorted(ticks)
    out = [("cpu_mhz.ticks", str(len(order)))]
    if order:
        for label, tick in (("start", order[0]), ("middle", order[len(order) // 2]),
                            ("end", order[-1])):
            out += [(f"cpu_mhz.{label}.{cpu}", mhz) for cpu, mhz in sorted(
                ticks[tick].items(), key=lambda kv: int(kv[0]))]
    return out


def _proc_uid(proc_root, pid):
    for line in (_read(os.path.join(proc_root, str(pid), "status")) or "").splitlines():
        if line.startswith("Uid:"):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def _under(path, roots):
    path = os.path.normpath(path) if path else ""
    return any(path == r or path.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


_REMOTE_OPERAND = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|[^/]*:)")


def _operands(argv):
    """The path operands of a command line: every argument after the program that is not an
    option, and the value of an ``--opt=VALUE`` option; a remote operand (``host:path``,
    ``rsync://...``) names no local path and is left out."""
    out = []
    for token in argv[1:]:
        if token.startswith("-"):
            if "=" not in token:
                continue
            token = token.split("=", 1)[1]
        if token and not _REMOTE_OPERAND.match(token):
            out.append(token)
    return out


def _touches_root(path, roots):
    """R1R-11: ``path`` lies under a campaign root or is an ancestor of one (a copy of it holds
    the root), path boundaries respected."""
    path = os.path.normpath(path)
    if _under(path, roots):
        return True
    prefix = path.rstrip(os.sep) + os.sep
    return any(r.startswith(prefix) for r in roots)


def _sync_touches(proc_root, pid, roots):
    """(touches, inspected, unresolved): whether a sync process's command line (each path
    operand, resolved against its working directory when that is readable; under a campaign
    root or an ancestor of one, R1R-11), working directory or open files lie under a campaign
    path; which of them could be read; and the relative operands that could not be resolved.
    Another user's cwd and fds are not readable without privilege (only its command line is),
    so for another user's process only absolute operands can be judged; an unresolved relative
    operand is recorded, never a block (owner APP-6: no replicate is lost to another user's
    unrelated rsync)."""
    inspected, hits, unresolved = [], False, []
    try:
        cwd = os.readlink(os.path.join(proc_root, str(pid), "cwd"))
    except OSError:
        cwd = None
    raw = _read(os.path.join(proc_root, str(pid), "cmdline"))
    if raw is not None:
        inspected.append("cmdline")
        for operand in _operands([a for a in raw.split("\0") if a]):
            if not os.path.isabs(operand):
                if cwd is None:
                    unresolved.append(operand)
                    continue
                operand = os.path.join(cwd, operand)
            hits = hits or _touches_root(operand, roots)
    if cwd is not None:
        inspected.append("cwd")
        hits = hits or _under(cwd, roots)
    try:
        fds = os.listdir(os.path.join(proc_root, str(pid), "fd"))
        inspected.append("fd")
        for fd in fds:
            try:
                hits = hits or _under(os.readlink(os.path.join(proc_root, str(pid), "fd", fd)),
                                      roots)
            except OSError:
                continue
    except OSError:
        pass
    return hits, inspected, unresolved


def host_env(proc_root="/proc", sys_root="/sys", linger=None, cpus=(), uid=None, paths=()):
    """boot_id, kernel release and CPU microcode, the user's linger state (``linger``, from
    linger_state), the cpufreq state (cpufreq_state: governor, driver, boost, ``cpus``'
    current frequencies), and the lsyncd check. Detection is node-wide: every process named
    lsyncd or rsync of any user and every TCP connection to the mirror
    (MIRROR_HOST, when configured) in /proc/net/tcp or tcp6 is recorded (``sync_processes``, ``mirror_connections``,
    ``sync_node_wide``). The blocking check (owner APP-6, 2026-11-04) is narrower: /proc shows
    every user's processes (no hidepid), and no sync process is owned by ``uid`` (the
    campaign's, default ours) or touches a campaign path (``paths``: its command line, working
    directory or open files under one), and no mirror connection is owned by ``uid``. A process
    or connection whose owner cannot be read blocks. The others are recorded only
    (``sync_foreign_processes``, ``sync_foreign_connections``). ``lsyncd_ok`` is None when
    /proc hides processes (UNREADABLE: never a pass)."""
    uid = os.getuid() if uid is None else uid
    roots = [os.path.normpath(os.path.realpath(x)) for x in paths if x] + \
        [os.path.normpath(x) for x in paths if x]
    read = _read
    cpuinfo = read(os.path.join(proc_root, "cpuinfo")) or ""
    microcode = sorted({line.split(":", 1)[1].strip() for line in cpuinfo.splitlines()
                        if line.startswith("microcode")})
    mounts = read(os.path.join(proc_root, "self", "mountinfo")) or ""
    hidepid = any(" /proc " in line and "hidepid" in line for line in mounts.splitlines())
    visible = not hidepid and read(os.path.join(proc_root, "1", "status")) is not None
    procs = []
    for pid in os.listdir(proc_root):
        if pid.isdigit():
            comm = (read(os.path.join(proc_root, pid, "comm")) or "").strip()
            if comm in SYNC_COMMS:
                owner = _proc_uid(proc_root, pid)
                touches, inspected, unresolved = _sync_touches(proc_root, pid, roots)
                if owner is None and not os.path.isdir(os.path.join(proc_root, pid)):
                    continue             # R1R-11: it exited between the scans (re-scanned)
                procs.append({"pid": int(pid), "comm": comm, "uid": owner,
                              "touches_campaign_paths": touches, "inspected": inspected,
                              "unresolved_relative_operands": unresolved,
                              "cmdline": (read(os.path.join(proc_root, pid, "cmdline")) or "")
                              .replace("\0", " ").strip()[:300],
                              "blocking": owner is None or owner == uid or touches})
    mirror = mirror_ip()
    v4 = _hex_ip(mirror) if mirror else None
    tables = (("tcp", v4), ("tcp6", "0000000000000000FFFF0000" + v4)) if v4 else ()
    conns = []
    for name, want in tables:
        for line in (read(os.path.join(proc_root, "net", name)) or "").splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[2].split(":")[0].upper() == want:
                try:
                    owner = int(fields[7])
                except (IndexError, ValueError):
                    owner = None
                conns.append({"table": name, "line": line.strip(), "uid": owner,
                              "blocking": owner is None or owner == uid})
    return {"schema": HOST_ENV_SCHEMA, "utc": utc_now(),
            "hostname": (read(os.path.join(proc_root, "sys", "kernel", "hostname"))
                         or "").strip() or None,
            "boot_id": (read(os.path.join(proc_root, "sys", "kernel", "random", "boot_id"))
                        or "").strip() or None,
            "kernel": (read(os.path.join(proc_root, "sys", "kernel", "osrelease"))
                       or "").strip() or None,
            "microcode": microcode[0] if len(microcode) == 1 else None,
            "microcode_values": microcode, "linger": linger,
            "proc_visible": visible, "sync_processes": procs, "mirror_connections": conns,
            "sync_uid": uid, "sync_campaign_paths": sorted(set(roots)),
            "sync_node_wide": bool(procs or conns),
            "sync_foreign_processes": [x for x in procs if not x["blocking"]],
            "sync_foreign_connections": [x for x in conns if not x["blocking"]],
            "lsyncd_ok": None if not visible else not any(
                x["blocking"] for x in procs + conns),
            **cpufreq_state(sys_root, cpus)}


def parse_cpu_list(text):
    """"1,3-5" -> [1, 3, 4, 5]; an empty text is no cpu."""
    cpus = set()
    for part in filter(None, (text or "").split(",")):
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()) or int(high or low) < int(low):
            raise ValueError(f"not a cpu list: {text!r}")
        cpus.update(range(int(low), int(high or low) + 1))
    return sorted(cpus)


# ------------------------------------------------------------------ the manifest's pins

def backend_pin_problems(manifest):
    """Plan §2.1: why a campaign manifest may not run on this backend. It must pin
    execution_backend = apptainer and pinning_method = affinity for every run (scope all,
    each under its own run_manifest key), so that the render refuses any other backend and an
    Apptainer run never binds to a manifest written for Docker (v10 pins neither)."""
    pinned = manifest.get("pinned") if isinstance(manifest, dict) else None
    problems = []
    for name, want in BACKEND_PINS:
        entry = pinned.get(name) if isinstance(pinned, dict) else None
        expected = {"value": want, "run_manifest_key": name, "scope": "all"}
        if not isinstance(entry, dict) or {k: entry.get(k) for k in expected} != expected:
            problems.append(f"pinned.{name} must be {expected}, got {entry!r}")
    return problems


# ------------------------------------------------------------------ CLI

def main(argv=None):
    p = argparse.ArgumentParser(description="Apptainer backend of the SEED comparison.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("image-defs")
    s.add_argument("--output-dir", required=True)
    s.add_argument("--images-dir", required=True)
    s = sub.add_parser("image-build")
    s.add_argument("--images-dir", required=True)
    s.add_argument("--key", required=True)
    s = sub.add_parser("image-verify")
    s.add_argument("--images-dir", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--evict", action="store_true",
                   help="drop each file's page cache first (run under numactl --membind=0)")
    s = sub.add_parser("plan")
    for name in ("--compose-json", "--override-json", "--output-dir", "--images-dir",
                 "--project-dir", "--run-dir", "--state-dir", "--unit-prefix", "--harness-cpus",
                 "--out"):
        s.add_argument(name, required=True)
    s.add_argument("--fabric-method", choices=FABRIC_METHODS, default="unshare")
    s.add_argument("--fabric-image", default=None,
                   help="the fabric image directory (image.sif, sandbox/, fabric-sandbox.json): "
                        "the fakeroot fabric only")
    s.add_argument("--isolation-mode", choices=ISOLATION_MODES, default="systemd-scope")
    s = sub.add_parser("fabric-sandbox")
    s.add_argument("--image-dir", required=True)
    s = sub.add_parser("stale-rootfs")
    s.add_argument("--dirs", default=None, help="comma-separated (default /tmp and $TMPDIR)")
    s.add_argument("--state-root", default=None,
                   help="also refuse a run state directory left under this root")
    s = sub.add_parser("remove-run-state")
    s.add_argument("--plan", required=True)
    s = sub.add_parser("remove-stale-state")
    s.add_argument("--path", required=True)
    s.add_argument("--state-root", required=True)
    s.add_argument("--fabric-image", required=True)
    s = sub.add_parser("cpu-mhz-sample")
    s.add_argument("--cpus", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--interval", type=float, default=10.0)
    s = sub.add_parser("cpu-mhz-summary")
    s.add_argument("--csv", required=True)
    s = sub.add_parser("check-allocation")
    s.add_argument("--map-cpus", required=True)
    s.add_argument("--allowed", required=True)
    s.add_argument("--sys-root", default="/sys")
    s = sub.add_parser("isolation-lines")
    s.add_argument("--plan", required=True)
    s.add_argument("--allowed", required=True)
    s.add_argument("--map-cpus", required=True)
    s.add_argument("--campaign-manifest", required=True,
                   help="the campaign manifest whose map at every k is the signature's layout "
                        "(fix round 2, R1R-2)")
    s = sub.add_parser("cotenancy")
    s.add_argument("--out", required=True)
    s.add_argument("--label", required=True, choices=("before", "after"))
    s = sub.add_parser("free-space")
    s.add_argument("--paths", required=True)
    s.add_argument("--floor-mib", type=int, required=True)
    s.add_argument("--experiment-dir", default=None)
    s = sub.add_parser("fabric")
    s.add_argument("--plan", required=True)
    s.add_argument("--state", required=True)
    for name in ("up", "down", "manifest-lines", "cgroups", "fabric-ownership"):
        s = sub.add_parser(name)
        s.add_argument("--plan", required=True)
        if name == "cgroups":
            s.add_argument("--by-host", action="store_true",
                           help="host containers only, by host name (the calibration check's)")
        if name == "manifest-lines":
            s.add_argument("--recorded", default=None,
                           help="the run_manifest.txt the lines are appended to: a "
                                "RENDER_PINNED_KEYS line it already has is not printed again")
    s = sub.add_parser("check-pins")
    s.add_argument("--campaign-manifest", required=True)
    s = sub.add_parser("host-env")
    s.add_argument("--out", required=True)
    s.add_argument("--gate", action="store_true",
                   help="exit 1 unless the lsyncd check passes")
    s.add_argument("--cpus", default="",
                   help="cpus whose scaling_cur_freq is recorded (the run's measured and "
                        "infrastructure cpus)")
    s.add_argument("--paths", default="",
                   help="campaign paths (comma separated: the checkout, the state root); a "
                        "sync process of another user touching one blocks (APP-6)")
    args = p.parse_args(argv)
    try:
        if args.command == "image-defs":
            for key, entry in sorted(image_defs(args.output_dir, args.images_dir).items()):
                print(f"{key} {entry['base']} {','.join(entry['services'])}")
        elif args.command == "image-build":
            print(json.dumps(image_build(args.images_dir, args.key), indent=1, sort_keys=True))
        elif args.command == "image-verify":
            want = load_image(args.images_dir, args.key)
            got = tree_digest(want["sandbox"], evict=args.evict)
            print(got)
            if got != want["tree_sha256"]:
                return _fatal(f"{want['sandbox']}: tree digest {got} != recorded "
                              f"{want['tree_sha256']}")
        elif args.command == "plan":
            plan = build_plan(compose=_load_json(args.compose_json),
                              override=_load_json(args.override_json),
                              output_dir=os.path.abspath(args.output_dir),
                              images_dir=os.path.abspath(args.images_dir),
                              project_dir=os.path.abspath(args.project_dir),
                              run_dir=os.path.abspath(args.run_dir),
                              state_dir=os.path.abspath(args.state_dir),
                              unit_prefix=args.unit_prefix, harness_cpus=args.harness_cpus,
                              apptainer=_apptainer(), fabric_method=args.fabric_method,
                              fabric_image=args.fabric_image,
                              isolation_mode=args.isolation_mode)
            _write_json(args.out, plan)
        elif args.command == "fabric":
            fabric(args.plan, args.state)
        elif args.command == "up":
            for name, cg in sorted(up(args.plan).items()):
                print(f"{name}={cg}")
        elif args.command == "down":
            left = down(args.plan)
            plan = _load_json(args.plan)
            tmp_problems = cleanup_fabric_tmp(plan) if plan["fabric"].get("tmp") else []
            if left:
                return _fatal(f"units of the run remain after the stop: {', '.join(left)}")
            if tmp_problems:
                return _fatal("; ".join(tmp_problems))
        elif args.command == "manifest-lines":
            plan = _load_json(args.plan)
            up_state = _load_json(os.path.join(plan["run_dir"], "apptainer", "up.json")) \
                if isolation_mode(plan) == "slurm-step" else None
            # read whole before the first line is printed (the driver appends to this file)
            recorded = recorded_pins(args.recorded) if args.recorded else ()
            for key, value in manifest_lines(plan, up_state, recorded):
                print(f"{key}={value}")
        elif args.command == "fabric-sandbox":
            print(json.dumps(fabric_sandbox_build(args.image_dir), indent=1, sort_keys=True))
        elif args.command == "stale-rootfs":
            dirs = args.dirs.split(",") if args.dirs else \
                ["/tmp"] + ([os.environ["TMPDIR"]] if os.environ.get("TMPDIR") else [])
            found = stale_rootfs(dirs)
            if found:
                return _fatal(f"stale Apptainer temporary sandboxes of this user exist: "
                              f"{', '.join(found)} (remove them first, through apptainer exec "
                              f"--fakeroot when needed)")
            states = stale_run_states(args.state_root) if args.state_root else []
            if states:
                return _fatal(f"run state left by an earlier (cut) run: {', '.join(states)} "
                              f"(remove it with remove-stale-state, through the fabric sandbox "
                              f"under --fakeroot when needed)")
        elif args.command == "remove-run-state":
            plan = _load_json(args.plan)
            problems = remove_tree(plan["state_dir"], plan["apptainer"],
                                   plan["fabric"].get("image"))
            if problems:
                return _fatal("; ".join(problems))
        elif args.command == "remove-stale-state":
            sandbox, _record = load_fabric_sandbox(args.fabric_image)
            problems = remove_stale_state(args.path, args.state_root, _apptainer(), sandbox)
            if problems:
                return _fatal("; ".join(problems))
        elif args.command == "cpu-mhz-sample":
            cpu_mhz_sample(parse_cpu_list(args.cpus), args.out, args.interval)
        elif args.command == "cpu-mhz-summary":
            for key, value in cpu_mhz_summary(args.csv):
                print(f"{key}={value}")
        elif args.command == "check-allocation":
            problems = check_allocation(parse_cpu_list(args.map_cpus),
                                        parse_cpu_list(args.allowed), args.sys_root)
            if problems:
                return _fatal("ALLOCATION: " + "; ".join(problems))
        elif args.command == "isolation-lines":
            plan = _load_json(args.plan)
            up_state = _load_json(os.path.join(plan["run_dir"], "apptainer", "up.json"))
            import campaign_runner       # noqa: E402  (fix round 2: the map at every k)
            layout = campaign_runner.all_map_cpus(_load_json(args.campaign_manifest))
            for key, value in isolation_lines(plan, parse_cpu_list(args.allowed),
                                              parse_cpu_list(args.map_cpus), up_state,
                                              layout_cpus=layout):
                print(f"{key}={value}")
        elif args.command == "cotenancy":
            doc = cotenancy()
            _write_json(args.out, doc)
            nf = doc["node_fields"]
            print(f"cotenancy.{args.label}.other_jobs={','.join(doc['other_jobs']) or 'none'}")
            print(f"cotenancy.{args.label}.node_cpualloc={nf.get('CPUAlloc')}")
            print(f"cotenancy.{args.label}.node_alloctres={nf.get('AllocTRES')}")
            print(f"cotenancy.{args.label}.other_user_processes={doc['other_user_processes']}")
        elif args.command == "free-space":
            free, threshold, problems = free_space(args.paths.split(","), args.floor_mib,
                                                   args.experiment_dir)
            for path, mib in free.items():
                print(f"free_mib.{path}={mib:.0f}")
            print(f"free_mib_threshold={threshold:.0f}")
            if problems:
                return _fatal("INSUFFICIENT_SPACE: " + "; ".join(problems))
        elif args.command == "cgroups":
            state = _load_json(os.path.join(_load_json(args.plan)["run_dir"], "apptainer",
                                            "up.json"))
            for name, cg in sorted(state["cgroups"].items()):
                if not args.by_host:
                    print(f"{name}={cg}")
                elif host_name(name) is not None:
                    print(f"{host_name(name)}={cg}")
        elif args.command == "fabric-ownership":
            plan = _load_json(args.plan)
            if plan["fabric"].get("method") != "fakeroot":
                return _fatal("fabric-ownership applies to a fakeroot fabric only")
            problems = fabric_ownership_problems(plan, os.path.abspath(args.plan))
            if problems:
                return _fatal(f"{len(problems)} entr{'y' if len(problems) == 1 else 'ies'} under "
                              f"the fakeroot fabric's bound paths: {'; '.join(problems[:10])}")
        elif args.command == "check-pins":
            problems = backend_pin_problems(_load_json(args.campaign_manifest))
            if problems:
                return _fatal(f"{args.campaign_manifest} does not pin the Apptainer backend: "
                              f"{'; '.join(problems)}")
        elif args.command == "host-env":
            doc = host_env(linger=linger_state(), cpus=parse_cpu_list(args.cpus),
                           paths=[x for x in args.paths.split(",") if x])
            _write_json(args.out, doc)
            if args.gate and doc["lsyncd_ok"] is not True:
                return _fatal("the lsyncd check did not pass "
                              f"(proc_visible={doc['proc_visible']}, "
                              f"blocking sync processes "
                              f"{[x for x in doc['sync_processes'] if x['blocking']]}, "
                              f"blocking mirror connections "
                              f"{sum(1 for x in doc['mirror_connections'] if x['blocking'])})")
    except (BackendError, OSError, KeyError, ValueError) as exc:
        return _fatal(f"{args.command}: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
