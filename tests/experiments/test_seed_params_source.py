"""F-20: VDF_PARAMS_FILE in the SEED attack server command is inert and names the
server's own default parameter file, so the server's refusal of a VDF_PARAMS_FILE that
names another file never fires for a SEED render. Only the topology that sets the
variable and the PoW-arm rewrite that strips it mention it; nothing reads it. The
frozen golden commands stay byte-identical. Static: tracked sources and the golden only;
no render, no Docker.
"""

import json
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.dos import detection_server as ds  # noqa: E402

GOLDEN = json.loads((HERE / "seed_default_commands.json").read_text())
SCANNED = ("src", "scripts", "experiments/seed", "experiments/scripts")
MENTIONS = ["experiments/seed/lib/seed_arms.py", "experiments/seed/topologies/vdf_seed_attack.py"]
MOUNT = "/vdf"


def test_only_the_setter_and_the_pow_rewrite_mention_vdf_params_file():
    hits = sorted(p.relative_to(PROJECT_ROOT).as_posix()
                  for base in SCANNED for p in (PROJECT_ROOT / base).rglob("*")
                  if p.suffix in (".py", ".sh") and "__pycache__" not in p.parts
                  and p.is_file() and p.relative_to(PROJECT_ROOT).as_posix()
                  != "src/dos/detection_server.py"
                  and "VDF_PARAMS_FILE" in p.read_text(errors="replace"))
    assert hits == MENTIONS


def test_the_frozen_value_is_the_container_default_and_is_accepted():
    rel = os.path.relpath(ds.DEFAULT_PARAMS_FILE, ds.PROJECT_ROOT).replace(os.sep, "/")
    servers = [c for case in GOLDEN.values() for c in case["commands"].get("vdf-server", [])]
    values = [m.group(1) for c in servers
              for m in [re.search(r"\bVDF_PARAMS_FILE=(\S+)", c)] if m]
    assert values == [f"{MOUNT}/{rel}"] * 3
    assert not any("--params-file" in c for c in servers)  # the server default applies
    for value in values:
        assert ds.params_env_conflict(value, environ={"VDF_PARAMS_FILE": value}) is None
