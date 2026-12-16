"""R3 (the final review's LOW-8; the owner's answer of 2026-10-27, "Add the refusal"): a schema-7
campaign manifest is manifest_version 11 or later. Its runs' ids and pinned hostnames (A25-06's
fix; OD-10, OD-11) switch on at manifest_version 11 (seed_arms.evidence_v11), so the loader refuses
a schema-7 manifest below it. Schema 6 (v10) loads as before.
"""

import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_c2_v11_tooling as tc2  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

seed_arms = tc2.seed_arms

# the head the final review read: the reference for "v10 unchanged"
BEFORE_REVIEW = "35aab975a86fcb58c0179128869e3c983940ce0e"


def at_version(version):
    def edit(doc):
        doc["manifest_version"] = version
    return edit


@pytest.mark.parametrize("version", [1, 9, 10])
def test_a_schema_7_manifest_below_version_11_is_refused(tmp_path, version):
    text = tc2.refused_doc(tmp_path, at_version(version))
    assert "a schema-7 manifest is manifest_version 11 or later" in text
    assert f"got {version}" in text and "A25-06" in text


@pytest.mark.parametrize("version", [11, 12])
def test_a_schema_7_manifest_at_version_11_or_later_loads(tmp_path, version):
    doc = json.loads(tc2.V11_PATH.read_text())
    at_version(version)(doc)
    c = tc2.load(doc, tmp_path)
    assert (c["schema_version"], c["manifest_version"]) == (7, version)
    assert seed_arms.evidence_v11(c)


def test_the_rule_is_the_evidence_version():
    assert seed_arms.EVIDENCE_MANIFEST_VERSION == 11


# --- v10 unchanged ---------------------------------------------------------------------------------

def before_review(path, dest):
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show", f"{BEFORE_REVIEW}:{path}"],
                          check=True, capture_output=True).stdout
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(blob)
    return dest


# Version-agnostic (owner, 2026-11-11): the second schema-6 manifest is v12 as it was committed
# (the cluster-l40 manifest of 2026-11-03, row 12 of the version table), read from the history.
# It was the live file, which is v12 only until v13 (schema 7) is installed.
V12_COMMIT = "256bd509e694d5a49c5a785a9f284786a5e9d316"
V12_SHA256 = "12ae0dbebe4d454e72d669b4e86143b6c2d3769c7d7eaa5f7f6321788652070a"
MANIFEST_REL = "experiments/seed/campaign_manifest.json"


def schema_6_manifest(which, tmp_path):
    if which == "v10":
        return tsv.CAMPAIGN_FIXTURE
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show", f"{V12_COMMIT}:{MANIFEST_REL}"],
                          check=True, capture_output=True).stdout
    assert hashlib.sha256(blob).hexdigest() == V12_SHA256
    path = tmp_path / "v12" / "campaign_manifest.json"
    path.parent.mkdir()
    path.write_bytes(blob)
    return path


@pytest.mark.parametrize("which", ["v10", "v12"])
def test_schema_6_manifests_load_as_before(tmp_path, which):
    """The v10 fixture and manifest v12 (read only)."""
    path = schema_6_manifest(which, tmp_path)
    old = tc2.module_of(before_review("experiments/seed/lib/seed_arms.py",
                                      tmp_path / "seed_arms.py"), "seed_arms_before_review")
    now = seed_arms.load_campaign_manifest_file(str(path))
    assert (now["schema_version"], now["manifest_version"]) == (6, {"v10": 10, "v12": 12}[which])
    assert now == old.load_campaign_manifest_file(str(path))


def test_the_live_manifest_is_v12_while_it_is_a_schema_6_manifest():
    """The live file stays covered by the test above for as long as it is schema 6."""
    live = PROJECT_ROOT / MANIFEST_REL
    if json.loads(live.read_text())["schema_version"] == 6:
        assert hashlib.sha256(live.read_bytes()).hexdigest() == V12_SHA256


def test_a_schema_6_manifest_below_version_11_still_loads(tmp_path):
    doc = json.loads(tsv.CAMPAIGN_FIXTURE.read_text())
    doc["manifest_version"] = 9
    assert tc2.load(doc, tmp_path)["manifest_version"] == 9


# --- the docs ---------------------------------------------------------------------------------------

def flat_section(rel, heading):
    level = heading.split(" ", 1)[0] + " "
    body = (PROJECT_ROOT / rel).read_text().split(heading + "\n", 1)[1]
    return " ".join(body.split("\n" + level, 1)[0].split())


def test_the_seed_readme_states_the_rule():
    body = flat_section("experiments/seed/README.md", "## T levels (schema 7)")
    assert "Its `manifest_version` is 11 or later" in body
    assert "the loader refuses a schema-7 manifest below it" in body
