"""Scratch checkouts and environments for SEED comparison-mode renders (tests only)."""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]

STAMP = "20261006T170000Z"
RUN_NAME = f"{STAMP}_r1"
# OD-13: a campaign-profile comparison render names its batch; these tests use the label
# that was the default before.
EXPERIMENT = "seed-comparison"
RD = f"/vdf/experiments/results/exp-pc/{EXPERIMENT}/stateless/{RUN_NAME}"
# S-2, OD-12: a PoW arm's run directory lies under its server's own results root, in the
# batch's folder.
POW_RUN_DIR_REL = {
    "hashcash": f"experiments/results/pow-hashcash/seed-comparison/{EXPERIMENT}/{RUN_NAME}",
    "equix": f"experiments/results/pow-equix/seed-comparison/{EXPERIMENT}/{RUN_NAME}"}
HC_REL = "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json"
HC_FROZEN = "docs/POW/hashcash/calibration-2026-10/FROZEN.md"
PARAMS_SHA = hashlib.sha256((PROJECT_ROOT / "data" / "vdf_params.txt").read_bytes()).hexdigest()
# F-01: every checkout carries the campaign manifest; comparison renders check against it.
CAMPAIGN_REL = "experiments/seed/campaign_manifest.json"
# D5 (owner, 2026-10-15): scratch checkouts carry a pinned copy of manifest v10, never the
# live file, so the live manifest can become v11 without a test change
# (test_seed_campaign_manifest.py pins its sha256 as version 10).
CAMPAIGN_FIXTURE = HERE / "campaign_manifest_v10.json"
# D5: the anchor whose foundation commit the calibration binding checks the run's commit
# against (docs/POW/README.md, "Ancestry anchors")
ANCHOR_REL = "docs/POW/recalibration-anchor.json"
# The campaign's pinned client and monitor values (campaign_manifest.json "pinned"), as a
# comparison render receives them from the environment (MONITOR_* from run_comparison.sh).
CAMPAIGN_ENV = {"LEGIT_COUNT": "10", "LEGIT_INTERVAL": "2", "ATTACKER_COUNT": "400",
                "MONITOR_CORE": "1", "MONITOR_INTERVAL": "1"}
# Paths the stub renderer writes into the scratch root: ignored, as ./output and
# experiments/results/ are in the real checkout. D5: logs/ as well, as in the real checkout,
# so no commit after the foundation touches it.
GITIGNORE = "/vdf_seed_attack.py\n/vdf_seed_baseline.py\n/seed_arms.py\n/scripts/\n/output/\n" \
            "/experiments/results/\n/data/master.key\n__pycache__/\n/logs/\n"


# R1-3: fixed commit dates, so two scratch checkouts of the same files get the same commits
# (a commit made one second later had another hash, and the two-key render test then saw two
# foundation commits)
GIT_DATES = {"GIT_AUTHOR_DATE": "2026-01-01T00:00:00+0000",
             "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+0000"}


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
                    "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args],
                   check=True, capture_output=True, env=dict(os.environ, **GIT_DATES))


def make_root(tmp_path, extra=()):
    """A scratch checkout: the parameter file, a master key, the frozen records with
    their FROZEN.md registries (and any ``extra`` repository-relative files), committed as
    the foundation; then (D5) the commit that sets the anchor to it, as on the target host."""
    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    shutil.copy(PROJECT_ROOT / "data" / "vdf_params.txt", root / "data" / "vdf_params.txt")
    (root / "data" / "master.key").write_bytes(b"k" * 32)
    for rel in (HC_REL, HC_FROZEN, CAMPAIGN_REL, *extra):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(CAMPAIGN_FIXTURE if rel == CAMPAIGN_REL else PROJECT_ROOT / rel, root / rel)
    (root / ".gitignore").write_text(GITIGNORE)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "scratch")
    set_anchor(root)
    return root


def set_anchor(root):
    """D5: commit the checkout's anchor (ANCHOR_REL, the repository's own with its
    foundation_commit replaced) naming the checkout's HEAD as the foundation."""
    doc = json.loads((PROJECT_ROOT / ANCHOR_REL).read_text())
    doc["foundation_commit"] = head(root)
    path = root / ANCHOR_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    _git(root, "add", ANCHOR_REL)
    _git(root, "commit", "-q", "-m", "set the recalibration anchor")


def head(root):
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def edit_campaign(root, edit):
    """Apply ``edit`` to the scratch checkout's campaign manifest and commit it."""
    path = root / CAMPAIGN_REL
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data, indent=2) + "\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "scratch campaign manifest")


def multi_host_campaign(data, legit=2, attackers=2):
    """Edit campaign manifest ``data`` in place to name ``legit`` legit hosts (AS 151) and
    ``attackers`` attacker hosts (AS 152) at .101, .102, ..., with the seed strides 1 and 100.
    Attacker host a gets cpus 2+4(a-1) .. 5+4(a-1) (k = 1, 2, 4), every legit host after
    legit-1 a cpu of its own after them; legit-1 keeps the D-2 layout's core 1."""
    data["hosts"]["legit"] = [{"name": f"legit-{i}", "asn": 151, "ip": f"10.151.0.{100 + i}"}
                              for i in range(1, legit + 1)]
    data["hosts"]["attacker"] = [{"name": f"attacker-{a}", "asn": 152,
                                  "ip": f"10.152.0.{100 + a}"} for a in range(1, attackers + 1)]
    data["seed_policy"].update(legit_host_stride=1, attacker_host_stride=100)
    cpu_map = data["cpu_map"]
    first = 2 + 4 * attackers
    cpu_map["legit"] = {"legit-1": "1",
                        **{f"legit-{i}": str(first + i - 2) for i in range(2, legit + 1)}}
    cpu_map["attacker"] = {f"attacker-{a}": {"1": f"{c}", "2": f"{c}-{c + 1}", "4": f"{c}-{c + 3}"}
                           for a, c in ((a, 2 + 4 * (a - 1)) for a in range(1, attackers + 1))}
    return data


def comparison_env(arm="vdf", k="2", **extra):
    env = {"COMPARISON": "1", "SELECTOR_MODE": "stateless", "ATTACKER_ABANDON": "false",
           "RUN_STAMP": STAMP, "ARM": arm, "ATTACKER_K": k, "EXPERIMENT": EXPERIMENT,
           **CAMPAIGN_ENV}
    if arm == "hashcash":
        env["POW_CALIBRATION_FILE"] = HC_REL
    env.update(extra)
    return env


EQ_DIR = "docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1"
EQ_REL = f"{EQ_DIR}/equix-localdev-20261006-1.json"
EQ_FROZEN = "docs/POW/equix/calibration-2026-10/FROZEN.md"
LIBEQUIX_SHA = "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee"
HOST_LIBEQUIX = pathlib.Path.home() / ".local" / "opt" / "equix" / "lib" / "libequix.so"


def make_home(tmp_path, content=None):
    """A HOME whose ~/.local/opt/equix/lib/libequix.so is a copy of the host library
    (or ``content``)."""
    home = tmp_path / "home"
    lib = home / ".local" / "opt" / "equix" / "lib"
    lib.mkdir(parents=True)
    if content is None:
        shutil.copy(HOST_LIBEQUIX, lib / "libequix.so")
    else:
        (lib / "libequix.so").write_bytes(content)
    return home


def equix_env(tmp_path, k="2", home=None, **extra):
    env = comparison_env("vdf", k, ARM="equix", POW_CALIBRATION_FILE=EQ_REL,
                         HOME=str(home if home is not None else make_home(tmp_path)))
    env.update(extra)
    return env
