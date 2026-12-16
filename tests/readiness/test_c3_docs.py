"""C3 (W9: documentation; override 9 and the owner's B1 condition 6): the documents say what the
code does. One test per row of PLAN W9's table. Where a document restates the code, the test reads the code itself: the server's
argument parser, the selector and growth constants, the topologies' warm-ups, the clients' flags
and the D1 estimator.
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT, PROJECT_ROOT / "experiments" / "seed" / "lib",
              PROJECT_ROOT / "experiments" / "seed" / "validation"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

SEED_README = "experiments/seed/README.md"


def text(rel):
    return (PROJECT_ROOT / rel).read_text()


def flat(rel):
    """The document with its whitespace collapsed (a sentence may wrap)."""
    return " ".join(text(rel).split())


def sections(doc, level="## "):
    """{heading line: its body} of the sections that start with ``level``."""
    out, heading = {}, None
    for line in doc.splitlines():
        if line.startswith(level):
            heading = line
            out[heading] = []
        elif heading is not None and line.startswith("#") and not line.startswith(level + "#"):
            heading = None
        elif heading is not None:
            out[heading].append(line)
    return {h: " ".join(" ".join(body).split()) for h, body in out.items()}


def one_section(doc, prefix, level="## "):
    (body,) = [b for h, b in sections(doc, level).items() if h.startswith(prefix)]
    return body


# --- W9 row 1: the constants of the calibration and of the maximum T ------------------------

def test_d1_names_the_statistic_the_calibration_code_computes():
    """D12: the mean, after verifying it in code (D1's estimator)."""
    from experiments.scripts.pow_calibration import d1
    assert d1.R_HASH_ESTIMATOR == "attempts-per-mean-wall"


def test_the_maximum_t_is_the_owners_rule():
    """The constants of the owner's B1 condition 6."""
    from src.dos.detection_server import MAX_BASE_T
    from src.vdf_selector.growth import MAX_TIME_PARAMETER
    assert MAX_BASE_T == 50_000_000
    assert MAX_TIME_PARAMETER == 5_000_000


# --- W9 row 3: README.md -----------------------------------------------------------------------

def test_readme_states_the_two_cohorts():
    doc = flat("README.md")
    assert "never see the puzzle" in doc and "quiet cohort" in doc


# --- W9 row 5: docs/architecture/stateless-selector.md -------------------------------------------

def table_row(doc, flag):
    (row,) = [line for line in doc.splitlines() if line.startswith(f"| `{flag}` |")]
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def test_stateless_reference_states_the_code_defaults():
    from src.vdf_selector.constants import DEFAULT_EPOCH_DURATION_SECONDS
    from src.vdf_selector.growth import DEFAULT_GROWTH_MODEL, SUPPORTED_GROWTH_MODELS
    doc = text("docs/architecture/stateless-selector.md")
    assert table_row(doc, "--epoch-duration")[2] == f"`{DEFAULT_EPOCH_DURATION_SECONDS}` (seconds)"
    growth = table_row(doc, "--growth-model")
    assert growth[2] == f"`{DEFAULT_GROWTH_MODEL}`"
    assert all(model in growth[1] for model in SUPPORTED_GROWTH_MODELS)
    assert f"(default: {DEFAULT_EPOCH_DURATION_SECONDS} seconds" in doc
    (line,) = [x for x in doc.splitlines() if "5s × 3 = 15s" in x]
    assert "campaign" in line


# --- W9 row 6: experiments/seed/README.md -----------------------------------------------------

def test_seed_readme_states_the_topologies_warmups_and_windows():
    import seed_arms
    attack = text("experiments/seed/topologies/vdf_seed_attack.py")
    baseline = text("experiments/seed/topologies/vdf_seed_baseline.py")
    assert re.search(r"^BGP_WARMUP_SEC = 0+$", attack, re.M)
    assert re.search(r"^BGP_WARMUP_SEC = 90$", baseline, re.M)
    assert seed_arms.COMPARISON_WARMUP_SEC == 20
    for name, value in (("A", 10), ("B", 180), ("C", 10)):
        assert re.search(rf"^WINDOW_{name}_SEC = {value}$", attack, re.M)
    doc = flat(SEED_README)
    # the baseline topology's own section keeps its (true) 90 s
    attack = one_section(text(SEED_README), "### Attack pilot", level="### ")
    assert "Clients sleep 90 seconds" not in attack
    for phrase in ("0 s in a pilot render", "20 s in a comparison render",
                   "only the baseline topology waits 90 s", "**10–190:** Window B"):
        assert phrase in doc, phrase


def test_seed_readme_sampling_window_holds_only_for_time_based_renders():
    (sentence,) = [s for s in flat(SEED_README).split(". ") if "across all three windows" in s]
    assert "time-based" in sentence


def test_seed_readme_rf_lines_are_current():
    """RV-5: per arm (D3 (a)), pairing per run_idx and the aggregate's infinite RF (AGG-6)."""
    body = one_section(text(SEED_README), "## Defense-off run and the Reduction Factor")
    for phrase in ("RF_CROSS_ARM", "run_idx", "`Infinity`", "RF_UNDEFINED", "defense-off/"):
        assert phrase in body, phrase


def test_seed_readme_documents_the_v11_mechanics():
    doc = text(SEED_README)
    for heading in ("## T levels (schema 7)", "## The time-bounded attack (schema 7)",
                    "## The saturation guard (schema 7)"):
        assert heading in doc, heading


# --- W9 row 7: the --record-lists help (A25-11) ------------------------------------------------

def test_the_record_lists_help_names_the_real_default():
    from src.dos.detection_server import DEFAULT_RECORD_LISTS, build_arg_parser
    (action,) = [a for a in build_arg_parser()._actions if "--record-lists" in a.option_strings]
    assert action.default == DEFAULT_RECORD_LISTS == "off"
    assert "full (in-memory lists)" in action.help
    assert action.help.index("default") > action.help.index("off (")


# --- the follow-up: an item CHECKPOINT routed to C3 -------------------------------------------

def test_the_dependency_lines_name_every_pinned_requirement():
    """A3 review I4: requirements.txt pins pycryptodome and gmpy2."""
    pins = [line.split("==")[0] for line in text("requirements.txt").splitlines()
            if line and not line.startswith("#")]
    assert pins == ["pycryptodome", "gmpy2"]
