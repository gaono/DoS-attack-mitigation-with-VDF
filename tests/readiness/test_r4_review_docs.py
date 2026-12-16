"""R4 (the final review's MEDIUM-2): a correction of the batch's own text.
- D-11 and the SEED README said k = 8 is refused at L0 without qualification. A defended run at L0
  is refused k = 8; every defense-off baseline runs at defense_off.level (L0) with the k its arm's
  defended cells use (a VDF cell's RF baseline is its own arm at the same k, k = 8 included).
"""

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_c2_v11_tooling as tc2  # noqa: E402


def flat_section(rel, heading):
    """The body of the section ``heading`` (to the next heading of its level), whitespace
    collapsed."""
    level = heading.split(" ", 1)[0] + " "
    body = (PROJECT_ROOT / rel).read_text().split(heading + "\n", 1)[1]
    return " ".join(body.split("\n" + level, 1)[0].split())


# --- the README: k = 8 at L0 is refused for a defended run ----------------------------------------

def test_the_readme_per_level_k_names_defended_runs():
    body = flat_section("experiments/seed/README.md", "## T levels (schema 7)")
    assert "k = 8 only at L1–L3 for a defended run (`T_LEVEL_K`)" in body
    assert "a defense-off baseline runs at `defense_off.level` with the k of its arm's defended " \
           "cells" in body


def test_the_text_is_the_codes_rule(tmp_path):
    """L0's set has no 8; a defended k = 8 render at L0 is refused; a VDF defense-off baseline
    renders at L0 with k = 8."""
    assert tc2.V11["levels"]["L0"]["attacker_k_allowed"] == [1, 2, 4]
    on, off = tmp_path / "on", tmp_path / "off"
    on.mkdir()
    off.mkdir()
    assert "k = 8 only at L1-L3" in tc2.render_refused(on, arm="vdf", k=8, level="L0")
    _commands, manifest, _build = tc2.render(off, arm="vdf", k=8, level="L0", DEFENSE="off")
    assert (manifest["attacker_k"], manifest["t_level"], manifest["defense"]) == ("8", "L0", "off")
