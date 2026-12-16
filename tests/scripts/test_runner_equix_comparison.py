"""N-03 / owner decision D4: the split runner's comparison path refuses the test calibration
flag for every PoW arm, and accepts only an Equi-X record listed frozen in
``docs/POW/equix/calibration-2026-10/FROZEN.md``.

``RunConfig.dependency_errors()`` runs before the result directory or any process exists. In
``--comparison`` mode it refuses ``--allow-test-calibration`` for both PoW arms (the flag admits
synthetic test records and, for Equi-X, skips the registry in the server and client loaders),
and with ``--arm equix`` it checks the calibration file against the registry. The development
path keeps the flag. Nothing is launched.
"""

import hashlib
import json
import os
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.split_experiment_runner import RunConfig  # noqa: E402
from src.pow import calibration as calibration_module  # noqa: E402
from src.pow.backends import EQUIX_FROZEN_MD  # noqa: E402
from src.pow.calibration import FROZEN_REGISTRY_COLUMNS, canonical_json  # noqa: E402
from tests.pow.conftest import make_hashcash_record_dict  # noqa: E402


def _record(tmp_path, calibration_id="equix-comparison-test"):
    """An experimental record file whose bytes the registry can list (the runner only
    checks the listing; the server and client loaders validate the payload)."""
    record = make_hashcash_record_dict(calibration_id=calibration_id, backend_name="equix-hashx",
                                       experimental=True)
    record["raw_samples_path"], record["raw_samples_sha256"] = "samples.csv", "0" * 64
    record["measurement"]["host_class"] = "local"
    record.pop("integrity_sha256")
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    path = tmp_path / f"{calibration_id}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def _config(tmp_path, cal, **kw):
    overrides = dict(experiment_type="accumulation", selector_mode="stateless", arm="equix",
                     pow_calibration_file=str(cal), legit_count=1, attack_count=0,
                     result_base=str(tmp_path / "results"), run_id="equix-comparison-test",
                     server_port=65497, params_file="data/vdf_params.txt")
    overrides.update(kw)
    return RunConfig(overrides, repo_root=PROJECT_ROOT)


def _registry_errors(cfg):
    return [e for e in cfg.dependency_errors()
            if "FROZEN.md" in e or "--allow-test-calibration" in e]


@pytest.fixture
def listed(tmp_path, monkeypatch):
    """A tmp_path registry in place of the Equi-X FROZEN.md that lists ``path``."""
    registry = tmp_path / "FROZEN.md"
    monkeypatch.setattr(calibration_module, "frozen_registry_path",
                        lambda name, **kw: registry if name == "equix-hashx" else None)

    def _list(path):
        cells = {"calibration_id": "equix-comparison-test", "record_path": path.name,
                 "record_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                 "calibration_digest": "0" * 32, "host_class": "local",
                 "raw_samples_availability": "committed", "git_head_full": "0" * 40,
                 "utc": "2026-10-06T00:00:00Z", "status": "frozen"}
        registry.write_text("| " + " | ".join(f"`{cells[c]}`" for c in FROZEN_REGISTRY_COLUMNS)
                            + " |\n", encoding="utf-8")
    return _list


def test_comparison_refuses_an_unlisted_equix_record(tmp_path):
    cal = _record(tmp_path)
    errors = _registry_errors(_config(tmp_path, cal, comparison=True))
    assert len(errors) == 1 and EQUIX_FROZEN_MD in errors[0] and "not listed" in errors[0]


def test_comparison_refuses_the_test_flag_for_equix(tmp_path, listed):
    cal = _record(tmp_path)
    listed(cal)
    errors = _registry_errors(_config(tmp_path, cal, comparison=True, allow_test_calibration=True))
    assert len(errors) == 1 and "--allow-test-calibration" in errors[0]
    assert EQUIX_FROZEN_MD in errors[0]


def test_comparison_accepts_a_listed_equix_record(tmp_path, listed):
    cal = _record(tmp_path)
    listed(cal)
    assert _registry_errors(_config(tmp_path, cal, comparison=True)) == []
    cal.write_bytes(cal.read_bytes() + b"\n")  # any change to the listed bytes is refused
    errors = _registry_errors(_config(tmp_path, cal, comparison=True))
    assert len(errors) == 1 and "sha256" in errors[0]


def test_development_runs_keep_the_test_flag(tmp_path):
    cal = _record(tmp_path)
    for arm in ("equix", "hashcash"):
        assert _registry_errors(_config(tmp_path, cal, arm=arm, allow_test_calibration=True)) == []


def test_comparison_refuses_the_test_flag_for_hashcash(tmp_path):
    """N-03, Hashcash part (owner decision, E8 follow-up): the same comparison-mode refusal of
    the test flag; a Hashcash record needs no registry listing here (its FROZEN.md stays
    enforced by the Pilot tooling)."""
    cal = _record(tmp_path)
    errors = _registry_errors(_config(tmp_path, cal, arm="hashcash", comparison=True,
                                      allow_test_calibration=True))
    assert len(errors) == 1
    assert "--allow-test-calibration" in errors[0] and "--arm hashcash" in errors[0]
    assert _registry_errors(_config(tmp_path, cal, arm="hashcash", comparison=True)) == []
