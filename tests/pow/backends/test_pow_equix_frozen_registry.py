"""F-08 / owner decision D4: the Equi-X frozen-record registry
``docs/POW/equix/calibration-2026-10/FROZEN.md``.

The mechanism mirrors Hashcash's ``FROZEN.md``: an append-only table of records by sha256,
where the latest row of a calibration id is its status. ``load_calibration`` refuses an
Equi-X record that is not listed ``frozen`` with the file's sha256 and host class, unless
the explicit test flag (``allow_non_experimental=True``, ``--allow-test-calibration``) is
given. Tier F: the backend is the fake native adapter; every record is written under
``tmp_path`` and the real registry is only read.
"""

import hashlib
import os

import pytest

from src.pow import calibration as calibration_module
from src.pow.backends import (BACKEND_FROZEN_REGISTRIES, EQUIX_CALIBRATION_DIR, EQUIX_FROZEN_MD,
                              HASHCASH_CALIBRATION_DIR, HASHCASH_FROZEN_MD, archived_root_of,
                              frozen_registry_path)
from src.pow.backends.equix.backend import EquixBackend
from src.pow.calibration import (FROZEN_REGISTRY_COLUMNS, CalibrationError, load_calibration,
                                 read_frozen_registry, require_frozen_record)
from tests.pow.conftest import make_hashcash_record_dict, write_record
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CALIBRATION_ID = "equix-synthetic-test"
REGISTRY_HEADER = ("# Equi-X frozen calibration records\n\n"
                   "| " + " | ".join(FROZEN_REGISTRY_COLUMNS) + " |\n"
                   "|" + "---|" * len(FROZEN_REGISTRY_COLUMNS) + "\n")


def _backend():
    return EquixBackend(native=build_fake(FakeNativeConfig()), hashx_mode="compiled",
                        role="server")


def _experimental(record, host_class="local"):
    record["experimental"] = True
    record["raw_samples_path"] = "samples.csv"
    record["raw_samples_sha256"] = "0" * 64
    if host_class is not None:
        record["measurement"]["host_class"] = host_class


def _record_file(make_equix_calibration, tmp_path, name="record.json", **kw):
    """An experimental synthetic Equi-X record under tmp_path (loaded once with the flag)."""
    make_equix_calibration(_backend(), mutate=lambda r: _experimental(r, **kw), name=name)
    return tmp_path / name


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _row(**over):
    cells = {"calibration_id": CALIBRATION_ID, "record_path": "record.json",
             "record_sha256": "0" * 64, "calibration_digest": "0" * 32, "host_class": "local",
             "raw_samples_availability": "committed", "git_head_full": "0" * 40,
             "utc": "2026-10-06T00:00:00Z", "status": "frozen"}
    cells.update(over)
    return "| " + " | ".join(f"`{cells[c]}`" for c in FROZEN_REGISTRY_COLUMNS) + " |\n"


@pytest.fixture
def registry(tmp_path, monkeypatch):
    """A tmp_path registry in place of the Equi-X FROZEN.md; returns a writer."""
    path = tmp_path / "FROZEN.md"

    def _write(*rows):
        path.write_text(REGISTRY_HEADER + "".join(rows), encoding="utf-8")
        return path

    real = frozen_registry_path
    monkeypatch.setattr(calibration_module, "frozen_registry_path",
                        lambda name, **kw: path if real(name, **kw) is not None else None)
    _write()
    return _write


def test_registry_is_defined_once_for_equix_only():
    # owner decision (E8 follow-up): the README layout rule, the same place as Hashcash's
    assert EQUIX_FROZEN_MD == "docs/POW/equix/calibration-2026-10/FROZEN.md"
    assert EQUIX_FROZEN_MD == f"{EQUIX_CALIBRATION_DIR}/FROZEN.md"
    assert HASHCASH_FROZEN_MD == f"{HASHCASH_CALIBRATION_DIR}/FROZEN.md"
    assert os.path.isfile(os.path.join(PROJECT_ROOT, EQUIX_FROZEN_MD))
    assert not os.path.exists(os.path.join(PROJECT_ROOT, "docs", "POW", "equix", "FROZEN.md"))
    assert BACKEND_FROZEN_REGISTRIES == {"equix-hashx": EQUIX_FROZEN_MD}
    assert str(frozen_registry_path("equix-hashx")) == os.path.join(PROJECT_ROOT, EQUIX_FROZEN_MD)
    assert frozen_registry_path("hashcash-sha256") is None
    assert archived_root_of(os.path.join(PROJECT_ROOT, EQUIX_FROZEN_MD)) is None  # writable


def test_the_committed_registry_parses_and_lists_no_pilot_record():
    path = os.path.join(PROJECT_ROOT, EQUIX_FROZEN_MD)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    assert "| " + " | ".join(FROZEN_REGISTRY_COLUMNS) + " |" in text
    listed = {e["calibration_id"] for e in read_frozen_registry(path)}
    assert not listed & {"equix-localdev-20260930-1", "equix-localdev-20260930-2"}


def test_unlisted_record_is_refused_without_the_flag_and_loads_with_it(make_equix_calibration,
                                                                       tmp_path):
    """The real registry lists no synthetic record: refused, the error naming the registry."""
    path = _record_file(make_equix_calibration, tmp_path)
    with pytest.raises(CalibrationError) as exc:
        load_calibration(str(path), backend=_backend())
    assert EQUIX_FROZEN_MD in str(exc.value) and "not listed" in str(exc.value)
    assert _sha256(path) in str(exc.value)
    loaded = load_calibration(str(path), backend=_backend(), allow_non_experimental=True)
    assert loaded.calibration_id == CALIBRATION_ID


def test_listed_record_loads_without_the_flag(make_equix_calibration, tmp_path, registry):
    path = _record_file(make_equix_calibration, tmp_path)
    registry(_row(record_sha256=_sha256(path)))
    loaded = load_calibration(str(path), backend=_backend())
    assert (loaded.calibration_id, loaded.experimental) == (CALIBRATION_ID, True)


def test_listing_with_another_sha256_is_refused(make_equix_calibration, tmp_path, registry):
    path = _record_file(make_equix_calibration, tmp_path)
    listed = registry(_row(record_sha256="ab" * 32))
    with pytest.raises(CalibrationError) as exc:
        load_calibration(str(path), backend=_backend())
    assert str(listed) in str(exc.value) and "ab" * 32 in str(exc.value)
    assert _sha256(path) in str(exc.value)


def test_only_the_latest_row_of_an_id_counts(make_equix_calibration, tmp_path, registry):
    path = _record_file(make_equix_calibration, tmp_path)
    sha = _sha256(path)
    for rows in ([_row(record_sha256=sha, status="candidate")],
                 [_row(record_sha256=sha), _row(record_sha256=sha, status="rejected")],
                 [_row(calibration_id="another-record", record_sha256=sha)]):
        registry(*rows)
        with pytest.raises(CalibrationError, match="FROZEN.md"):
            load_calibration(str(path), backend=_backend())
    registry(_row(record_sha256=sha, status="candidate"), _row(record_sha256=sha))
    assert load_calibration(str(path), backend=_backend()).calibration_id == CALIBRATION_ID


def test_host_class_must_match_the_listing(make_equix_calibration, tmp_path, registry):
    for name, host_class in (("h100.json", "h100"), ("none.json", None)):
        path = _record_file(make_equix_calibration, tmp_path, name=name, host_class=host_class)
        registry(_row(record_sha256=_sha256(path), host_class="local"))
        with pytest.raises(CalibrationError, match="host class"):
            load_calibration(str(path), backend=_backend())


def test_require_frozen_record_is_the_same_check_on_a_file(make_equix_calibration, tmp_path,
                                                           registry):
    path = _record_file(make_equix_calibration, tmp_path)
    with pytest.raises(CalibrationError, match="not listed"):
        require_frozen_record(str(path), "equix-hashx")
    registry(_row(record_sha256=_sha256(path)))
    assert require_frozen_record(str(path), "equix-hashx") is None
    assert require_frozen_record(str(tmp_path / "absent.json"), "hashcash-sha256") is None


def test_hashcash_records_are_not_checked_against_a_registry(tmp_path):
    """Hashcash's FROZEN.md stays enforced by its Pilot tooling, not by the loader."""
    from src.pow.backends.hashcash.backend import HashcashBackend
    record = make_hashcash_record_dict(experimental=True)
    record["raw_samples_path"], record["raw_samples_sha256"] = "samples.csv", "0" * 64
    record.pop("integrity_sha256")
    record["integrity_sha256"] = hashlib.sha256(
        calibration_module.canonical_json(record)).hexdigest()
    path = write_record(tmp_path, record)
    assert load_calibration(path, backend=HashcashBackend()).experimental is True
