"""X7 (the 2026-10-28 pre-server fixes; the owner's override of the gate, through a provable
ceremony): the compatibility shim src/vdf_selector/vdf_selector.py may go once the frozen golden
capture driver no longer imports it.

* The driver's two shim imports (capture_t_golden.py:69 and :163) now name the real module; every
  name they imported through the shim is the real module's own object.
* The T-growth golden is re-captured with that driver into a new file at a new annotated tag. The old
  golden (t_growth_golden_exp123.json, captured at measurements-exp123) and its tag stay untouched,
  and a permanent chain test proves the new golden's value payload is the old one's, byte for byte.
"""

import hashlib
import importlib
import json
import pathlib
import subprocess
import sys
import types

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

GROWTH_DIR = PROJECT_ROOT / "tests" / "vdf_selector" / "growth"
DRIVER = GROWTH_DIR / "capture_t_golden.py"
NEW_GOLDEN = GROWTH_DIR / "t_growth_golden_recapture_20261028.json"
OLD_GOLDEN = GROWTH_DIR / "t_growth_golden_exp123.json"
SHIM_REL = "src/vdf_selector/vdf_selector.py"
REAL = "src.vdf_selector.stateful_vdf_selector"
NEW_TAG = "thesis-t-growth-recapture-2026-10-28"
OLD_TAG, OLD_SOURCE_COMMIT = "measurements-exp123", "ae57d1bc861a6c7574e508a5b15110aa509f7e8d"
# the capture: the edited driver on a clean clone of SOURCE_COMMIT (the tree before the shim's
# removal); NEW_TAG is the commit that adds the new golden and these tests
SOURCE_COMMIT = "6b6092dfc1a8b1174cb3baad7f95e693e51a8bdb"
OLD_GOLDEN_SHA256 = "1b410c3949e60be34efd3635e5a9051ddf2a87f5a6bf2e8626911db69b4a05f0"
VALUE_PAYLOAD_SHA256 = "94d824bc3dbcc8061ef93bc30330f78a7fab404a75985fe8a03f9297f6fd548b"
NEW_DRIVER_SHA256 = "7e209b8493a7d01912d0f6470ea3ef7af214de446ad4e0c8b60a70e34e3766c3"
OLD_DRIVER_SHA256 = "6d29506021f9be1019e0c1412c926b013d80d44d5bba638dddb25f37733109b4"
OLD_DRIVER_COMMIT = "114fdad5b6085d26dd1779b173cb30ffc410103d"   # the old golden's commit
# the driver's two shim lines (1-based), before and after the edit
OLD_DRIVER_LINES = {69: "    from src.vdf_selector.vdf_selector import VDFSelector",
                    163: "    import src.vdf_selector.vdf_selector as sel_mod"}
DRIVER_LINES = {
    69: "    from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector as VDFSelector",
    163: "    import src.vdf_selector.stateful_vdf_selector as sel_mod",
}


def git(*args, text=True):
    return subprocess.run(["git", "-C", str(PROJECT_ROOT), *args], capture_output=True, text=text)


def shim_module():
    """The shim, imported while it exists; after its removal, its blob at NEW_TAG (the commit that
    re-froze the golden, before the shim's git rm) executed into a fresh module."""
    try:
        return importlib.import_module("src.vdf_selector.vdf_selector")
    except ModuleNotFoundError:
        blob = git("show", f"{NEW_TAG}:{SHIM_REL}", text=False)
        if blob.returncode != 0:
            pytest.skip("the shim is removed and the recapture tag is unavailable")
        module = types.ModuleType("vdf_selector_shim_at_" + NEW_TAG.replace("-", "_"))
        exec(compile(blob.stdout, SHIM_REL, "exec"), module.__dict__)
        return module


def value_payload(doc):
    """A capture's values (every cell's T, every sequence's seed, results and rng calls),
    serialized canonically; every other key is metadata."""
    return json.dumps({k: doc[k] for k in ("stateful", "stateless")}, sort_keys=True,
                      separators=(",", ":")).encode()


@pytest.fixture(scope="module")
def new():
    return json.loads(NEW_GOLDEN.read_text())


# --- step 3: the driver's shim imports are the real module's objects ----------------------------

def test_every_name_the_driver_imported_through_the_shim_is_the_real_modules_object():
    """Line 69 imported VDFSelector through the shim; line 163 bound the shim module as sel_mod,
    whose only attribute the driver reads is ``random`` (install_recorder), and only on a tree
    without growth.sample_randomness. Everything the shim exposes is the real module's object
    under the same name (VDFSelector: StatefulVDFSelector), and the shim exposes no ``random``."""
    shim, real = shim_module(), importlib.import_module(REAL)
    assert shim.VDFSelector is real.StatefulVDFSelector
    public = [n for n in vars(shim) if not n.startswith("__")]
    assert sorted(public) == sorted(shim.__all__)
    for name in shim.__all__:
        assert getattr(shim, name) is getattr(real, "StatefulVDFSelector"
                                              if name == "VDFSelector" else name), name
    assert not hasattr(shim, "random")
    from src.vdf_selector import growth
    assert callable(growth.sample_randomness)   # install_recorder never reads sel_mod here


def test_the_driver_imports_the_real_module_on_exactly_its_two_shim_lines():
    lines = DRIVER.read_text().splitlines()
    for number, text in DRIVER_LINES.items():
        assert lines[number - 1] == text, number
    assert not any("src.vdf_selector.vdf_selector" in line for line in lines)


# --- step 5: the re-frozen golden at its new tag, chained to the old one --------------------------

def test_the_new_golden_names_its_tag_and_pins_todays_driver(new):
    assert new["schema_version"] == 1
    assert (new["source_tag"], new["source_commit"]) == (NEW_TAG, SOURCE_COMMIT)
    driver = hashlib.sha256(DRIVER.read_bytes()).hexdigest()
    assert new["capture_driver_sha256"] == driver == NEW_DRIVER_SHA256
    assert "src.vdf_selector.vdf_selector" not in new["modules"]
    assert len(new["stateful"]["cells"]) == len(new["stateless"]["cells"]) == 270
    assert len(new["stateful"]["sequences"]) == len(new["stateless"]["sequences"]) == 30
    params = PROJECT_ROOT / "data" / "vdf_params.txt"
    if params.exists():
        assert hashlib.sha256(params.read_bytes()).hexdigest() == new["vdf_params_sha256"]


def test_the_new_tag_holds_the_captured_source(new):
    """The annotated tag NEW_TAG: its src/ is the captured tree's, and every module the capture
    loaded is a blob of the tag with the recorded sha256."""
    if git("rev-parse", "--verify", f"{NEW_TAG}^{{commit}}").returncode != 0:
        pytest.skip("git repository / the recapture tag unavailable")
    assert git("cat-file", "-t", f"refs/tags/{NEW_TAG}").stdout.strip() == "tag"
    assert git("merge-base", "--is-ancestor", SOURCE_COMMIT, NEW_TAG).returncode == 0
    assert git("diff", "--name-only", SOURCE_COMMIT, NEW_TAG, "--", "src").stdout == ""
    for name, info in new["modules"].items():
        blob = git("show", f"{NEW_TAG}:{info['file']}", text=False)
        assert blob.returncode == 0, name
        assert hashlib.sha256(blob.stdout).hexdigest() == info["sha256"], name


def test_the_chain_the_new_goldens_values_are_the_old_goldens(new):
    """The permanent chain: the re-frozen golden's value payload is the old golden's, byte for
    byte; the old golden and its tag are untouched."""
    raw = OLD_GOLDEN.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == OLD_GOLDEN_SHA256
    old = json.loads(raw)
    assert value_payload(new) == value_payload(old)
    assert hashlib.sha256(value_payload(new)).hexdigest() == VALUE_PAYLOAD_SHA256
    assert (old["source_tag"], old["source_commit"]) == (OLD_TAG, OLD_SOURCE_COMMIT)
    if git("rev-parse", "--verify", f"{OLD_TAG}^{{commit}}").returncode == 0:
        assert git("rev-parse", f"{OLD_TAG}^{{commit}}").stdout.strip() == OLD_SOURCE_COMMIT
        assert git("cat-file", "-t", f"refs/tags/{OLD_TAG}").stdout.strip() == "tag"


def test_the_driver_is_the_old_goldens_but_for_its_two_shim_lines():
    """The old driver (its blob at OLD_DRIVER_COMMIT, the old golden's capture_driver_sha256) and
    today's differ on exactly lines 69 and 163, the shim imports."""
    old_golden = json.loads(OLD_GOLDEN.read_text())
    blob = git("show", f"{OLD_DRIVER_COMMIT}:{DRIVER.relative_to(PROJECT_ROOT).as_posix()}",
               text=False)
    if blob.returncode != 0:
        pytest.skip("git repository unavailable")
    assert hashlib.sha256(blob.stdout).hexdigest() == OLD_DRIVER_SHA256 \
        == old_golden["capture_driver_sha256"]
    old_lines, new_lines = blob.stdout.decode().splitlines(), DRIVER.read_text().splitlines()
    assert len(old_lines) == len(new_lines)
    changed = {i + 1: (a, b) for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b}
    assert changed == {n: (OLD_DRIVER_LINES[n], DRIVER_LINES[n]) for n in (69, 163)}
