"""M6 (readiness review 2026-10-11): no client node of a comparison run can read the
server's HMAC master key.

Every SEED node bind-mounts the checkout at /vdf, and the stateless server of every arm
reads its token key from /vdf/data/master.key. In a comparison render (COMPARISON=1),
legit-1 and attacker-1 therefore get a read-only /dev/null over that file; the server node
keeps its mounts and start commands exactly as they were before the change.

The topology is rendered by the stub seedemu of seed_render.py (no Docker). The server's
mounts and start commands are compared with seed_server_node_golden.json, captured from the
same render of the unchanged topology (commit 6dfbc9c); its mount source, the scratch
checkout, is written there as <ROOT>. Since OD-12 (docs/plan_multihost.md C3) a PoW run
directory has the batch's folder (the EXPERIMENT seed-comparison of the test environment).
"""

import json
import os
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))

import seed_render  # noqa: E402

from seed_comparison_root import (  # noqa: E402
    EQ_FROZEN, EQ_REL, HOST_LIBEQUIX, comparison_env, edit_campaign, equix_env, make_root,
    multi_host_campaign,
)

GOLDEN = json.loads((HERE / "seed_server_node_golden.json").read_text())
SERVER = "vdf-server"
MASK = ("/vdf/data/master.key", "/dev/null", {"read_only": True})
needs_libequix = pytest.mark.skipif(not HOST_LIBEQUIX.is_file(),
                                    reason="needs the host libequix.so")
ARMS = ["vdf", "hashcash", pytest.param("equix", marks=needs_libequix)]


@pytest.mark.parametrize("arm", ARMS)
def test_clients_mask_the_master_key_and_the_server_node_is_unchanged(tmp_path, monkeypatch,
                                                                      arm):
    mounts = {}
    stub_add = seed_render._Node.addSharedFolder

    def add_shared_folder(node, node_path, host_path, *a, **k):
        mounts.setdefault(node.name, []).append((node_path, host_path, k))
        return stub_add(node, node_path, host_path, *a, **k)

    monkeypatch.setattr(seed_render._Node, "addSharedFolder", add_shared_folder)
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN) if arm == "equix" else ())
    env = equix_env(tmp_path, "4") if arm == "equix" else comparison_env(arm, "4")
    commands, _manifest = seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)
    checkout = os.path.realpath(root)

    # (b) the server node: mounts and start commands byte-identical to before the change
    server = GOLDEN[arm]
    assert mounts[SERVER] == [(node, checkout if host == "<ROOT>" else host, options)
                              for node, host, options in server["shared_folders"]]
    assert commands[SERVER] == server["start_commands"]

    # (a) every other node: the checkout at /vdf, the server's key masked read-only
    clients = set(commands) - {SERVER}
    assert clients == {"legit-1", "attacker-1"}
    for name in sorted(clients):
        assert ("/vdf", checkout, {}) in mounts[name], (name, mounts[name])
        assert MASK in mounts[name], (name, mounts[name])


@pytest.mark.parametrize("arm", ARMS)
def test_every_client_host_of_a_multi_host_render_masks_the_master_key(tmp_path, monkeypatch,
                                                                       arm):
    """docs/plan_multihost.md C2: with two legit and two attacker hosts every client node
    gets the mask, and the server node is still the golden one (its mounts and start
    commands do not depend on the number of hosts)."""
    mounts = {}
    stub_add = seed_render._Node.addSharedFolder

    def add_shared_folder(node, node_path, host_path, *a, **k):
        mounts.setdefault(node.name, []).append((node_path, host_path, k))
        return stub_add(node, node_path, host_path, *a, **k)

    monkeypatch.setattr(seed_render._Node, "addSharedFolder", add_shared_folder)
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN) if arm == "equix" else ())
    edit_campaign(root, multi_host_campaign)
    env = equix_env(tmp_path, "4") if arm == "equix" else comparison_env(arm, "4")
    env.update(LEGIT_HOSTS="2", ATTACKER_HOSTS="2")
    commands, _manifest = seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)
    checkout = os.path.realpath(root)
    server = GOLDEN[arm]
    assert mounts[SERVER] == [(node, checkout if host == "<ROOT>" else host, options)
                              for node, host, options in server["shared_folders"]]
    assert commands[SERVER] == server["start_commands"]
    clients = set(commands) - {SERVER}
    assert clients == {"legit-1", "legit-2", "attacker-1", "attacker-2"}
    for name in sorted(clients):
        assert ("/vdf", checkout, {}) in mounts[name], (name, mounts[name])
        assert MASK in mounts[name], (name, mounts[name])
