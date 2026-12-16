"""F-19: the SEED topologies resolve the host project directory (bind-mount source, run
directory root, parameter file) from --project-dir, then PROJECT_DIR, then the checkout
that holds the script; otherwise they fail. No developer path is a fallback. Rendered
with the stub seedemu of seed_render.py; no Docker."""

import os
import pathlib
import re
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402
from seed_comparison_root import comparison_env, make_root  # noqa: E402

MOUNT = "/vdf"
SCRIPTS = ("vdf_seed_attack.py", "vdf_seed_baseline.py")
PARAMS = (PROJECT_ROOT / "data" / "vdf_params.txt").read_text()
# Built by concatenation so this file does not match itself.
HOME_RE = re.compile(r"(?<![\w$])/(?:" + "home|Users|root" + r")/[A-Za-z0-9._-]+"
                     r"|/mnt/[a-z]/" + "Users" + r"/")
PATH_NAMES = ["plain", "with space", "with:colon", "dös-vdf-é"]


def params_root(base):
    root = base / "root"
    (root / "data").mkdir(parents=True)
    (root / "data" / "vdf_params.txt").write_text(PARAMS)
    return root


def checkout(base, git_file=False, missing=None):
    """A directory discovery accepts (unless ``missing`` names a marker to leave out)."""
    root = params_root(base)
    for d in ("src", "experiments/seed"):
        if d != missing:
            (root / d).mkdir(parents=True, exist_ok=True)
    if missing != ".git":
        if git_file:
            (root / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n")
        else:
            (root / ".git").mkdir()
    # the script lives in experiments/seed/, or elsewhere when that marker is left out
    sub = "tools" if missing == "experiments/seed" else "experiments/seed/topologies"
    script = root / sub / "vdf_seed_attack.py"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("# placeholder\n")
    return root, script


def resolve(argv=(), environ=None, script=None):
    return seed_arms.resolve_host_project_dir(list(argv), dict(environ or {}),
                                              None if script is None else str(script))


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def refusal(**kwargs):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        resolve(**kwargs)
    return str(info.value)


# --- resolution order ----------------------------------------------------------------------

def test_discovery_finds_the_checkout_that_holds_the_script(tmp_path):
    root, script = checkout(tmp_path)
    assert resolve(script=script) == (os.path.realpath(root), "discovered")


def test_discovery_finds_this_repository():
    assert resolve(script=SEED_DIR / "topologies" / "vdf_seed_attack.py") == (
        os.path.realpath(PROJECT_ROOT), "discovered")


def test_discovery_accepts_a_worktree_git_file(tmp_path):
    root, script = checkout(tmp_path, git_file=True)
    assert resolve(script=script)[0] == os.path.realpath(root)


@pytest.mark.parametrize("missing", ["src", ".git", "experiments/seed"])
def test_discovery_needs_every_marker_and_says_how_to_choose(tmp_path, missing):
    _, script = checkout(tmp_path, missing=missing)
    text = refusal(script=script)
    assert "--project-dir" in text and "PROJECT_DIR" in text


@pytest.mark.parametrize("cli", [True, False])
@pytest.mark.parametrize("env", [True, False])
@pytest.mark.parametrize("found", [True, False])
def test_precedence_is_cli_then_env_then_discovery(tmp_path, cli, env, found):
    a, b = params_root(tmp_path / "a"), params_root(tmp_path / "b")
    c, script = checkout(tmp_path / "c", missing=None if found else "src")
    argv = ["--project-dir", str(a)] if cli else []
    environ = {"PROJECT_DIR": str(b)} if env else {}
    if not (cli or env or found):
        assert "--project-dir" in refusal(argv=argv, environ=environ, script=script)
        return
    want = (a, "cli") if cli else (b, "env") if env else (c, "discovered")
    assert resolve(argv, environ, script) == (os.path.realpath(want[0]), want[1])


def test_equals_syntax_is_the_cli_form(tmp_path):
    a = params_root(tmp_path / "a")
    _, script = checkout(tmp_path / "c")
    assert resolve([f"--project-dir={a}"], {}, script) == (os.path.realpath(a), "cli")


@pytest.mark.parametrize("argv,text", [
    (["--project-dir", "A", "--project-dir", "A"], "more than once"),
    (["--project-dir", "A", "--project-dir=B"], "more than once"),
    (["--project-dir"], "needs a value"),
    (["--project-dir", ""], "needs a value"),
    (["--project-dir="], "needs a value"),
    (["--project-dir", "--other"], "needs a value"),
    (["--frobnicate"], "unexpected argument"),
    (["experiments/seed/topologies/vdf_seed_attack.py"], "unexpected argument"),
])
def test_malformed_command_lines_are_refused(tmp_path, argv, text):
    _, script = checkout(tmp_path)
    assert text in refusal(argv=argv, script=script)


# --- validation and normalisation ----------------------------------------------------------

@pytest.mark.parametrize("via", ["cli", "env"])
def test_an_explicit_nonexistent_path_fails_without_falling_back(tmp_path, via):
    _, script = checkout(tmp_path)          # discovery alone would succeed
    missing = str(tmp_path / "missing")
    kw = ({"argv": ["--project-dir", missing]} if via == "cli"
          else {"environ": {"PROJECT_DIR": missing}})
    text = refusal(script=script, **kw)
    assert "is not a directory" in text and missing in text
    assert ("--project-dir" if via == "cli" else "PROJECT_DIR") in text


def test_a_regular_file_is_not_a_project_dir(tmp_path):
    f = tmp_path / "file"
    f.write_text("x")
    assert "is not a directory" in refusal(environ={"PROJECT_DIR": str(f)},
                                           script=checkout(tmp_path)[1])


def test_a_directory_without_the_parameter_file_is_refused(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert "data/vdf_params.txt" in refusal(environ={"PROJECT_DIR": str(empty)},
                                            script=checkout(tmp_path)[1])


def test_an_empty_project_dir_is_unset(tmp_path):
    root, script = checkout(tmp_path)
    assert resolve([], {"PROJECT_DIR": ""}, script) == (os.path.realpath(root), "discovered")


@pytest.mark.parametrize("spelling", ["c/root", "./c/root/", "c/root/."])
def test_relative_and_trailing_slash_paths_are_normalised(tmp_path, monkeypatch, spelling):
    root, script = checkout(tmp_path / "c")
    monkeypatch.chdir(tmp_path)
    path, source = resolve([], {"PROJECT_DIR": spelling}, script)
    assert (path, source) == (os.path.realpath(root), "env") and not path.endswith("/")


def test_a_symlinked_checkout_resolves_to_its_target(tmp_path):
    root, _ = checkout(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(root)
    assert resolve([], {"PROJECT_DIR": str(link)}, None)[0] == os.path.realpath(root)
    via_link = link / "experiments" / "seed" / "topologies" / "vdf_seed_attack.py"
    assert resolve([], {}, via_link) == (os.path.realpath(root), "discovered")


def test_newline_and_nul_are_refused(tmp_path):
    odd = params_root(tmp_path / "a\nb")
    _, script = checkout(tmp_path / "c")
    assert "newline or NUL" in refusal(environ={"PROJECT_DIR": str(odd)}, script=script)
    assert "newline or NUL" in refusal(argv=["--project-dir", "a\x00b"], script=script)


@pytest.mark.parametrize("name", PATH_NAMES)
def test_unusual_but_valid_paths_resolve(tmp_path, name):
    root = params_root(tmp_path / name)
    assert resolve([], {"PROJECT_DIR": str(root)}, checkout(tmp_path / "c")[1])[0] == \
        os.path.realpath(root)


# --- renders: the mount, the run directory, the refusals -----------------------------------

def mounts(root):
    return [(MOUNT, os.path.realpath(root))]


@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("name", PATH_NAMES)
def test_a_temporary_checkout_is_the_mount_source_of_every_host(tmp_path, script, name):
    root = params_root(tmp_path / name)
    commands, manifest = seed_render.render(SEED_DIR / "topologies" / script, root, {"RUN_STAMP": "X"})
    assert set(seed_render.SHARED_FOLDERS) == set(commands)
    assert all(v == mounts(root) for v in seed_render.SHARED_FOLDERS.values())
    assert manifest is not None
    # Start commands use container paths only (this keeps the golden byte-identical).
    assert not any(os.path.realpath(root) in c for cs in commands.values() for c in cs)


@pytest.mark.parametrize("script", SCRIPTS)
def test_env_project_dir_is_used_even_when_the_script_runs_from_elsewhere(tmp_path, script):
    a = params_root(tmp_path / "a")
    b = tmp_path / "b"
    b.mkdir()
    seed_render.render(SEED_DIR / "topologies" / script, b, {"RUN_STAMP": "X"}, project_dir=a)
    assert all(v == mounts(a) for v in seed_render.SHARED_FOLDERS.values())
    assert list(a.glob("experiments/results/**/run_manifest.txt"))
    assert not (b / "experiments").exists()


def test_cli_project_dir_wins_over_an_invalid_env_in_a_render(tmp_path):
    a = params_root(tmp_path / "a")
    b = tmp_path / "b"
    b.mkdir()
    seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", b, {"RUN_STAMP": "X"},
                       argv=["--project-dir", str(a)], project_dir=tmp_path / "missing")
    assert all(v == mounts(a) for v in seed_render.SHARED_FOLDERS.values())


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_nonexistent_project_dir_stops_the_render_before_anything_is_written(tmp_path,
                                                                                script):
    scratch = tmp_path / "s"
    scratch.mkdir()
    with pytest.raises(SystemExit) as info:
        seed_render.render(SEED_DIR / "topologies" / script, scratch, {"RUN_STAMP": "X"},
                           project_dir=tmp_path / "missing")
    assert "FATAL:" in str(info.value) and "is not a directory" in str(info.value)
    assert not (scratch / "output" / ".scenario").exists()
    assert not (scratch / "experiments").exists()


@pytest.mark.parametrize("script", SCRIPTS)
def test_no_project_dir_and_no_checkout_fails_clearly(tmp_path, script):
    scratch = params_root(tmp_path)          # parameters present, but not a repository
    with pytest.raises(SystemExit) as info:
        seed_render.render(SEED_DIR / "topologies" / script, scratch, {"RUN_STAMP": "X"}, project_dir=None)
    assert "--project-dir" in str(info.value) and "PROJECT_DIR" in str(info.value)
    assert not (scratch / "experiments").exists()


def test_the_test_runners_argv_never_reaches_the_topology(tmp_path, monkeypatch):
    root = params_root(tmp_path)
    monkeypatch.setattr(sys, "argv", ["pytest", "--project-dir", "/nonexistent"])
    seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, {"RUN_STAMP": "X"})
    assert all(v == mounts(root) for v in seed_render.SHARED_FOLDERS.values())


def test_the_render_copies_the_topology_unchanged(tmp_path):
    root = params_root(tmp_path)
    seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, {"RUN_STAMP": "X"})
    assert (root / "vdf_seed_attack.py").read_bytes() == \
        (SEED_DIR / "topologies" / "vdf_seed_attack.py").read_bytes()


# --- comparison mode -----------------------------------------------------------------------

def test_comparison_needs_the_project_dir_as_working_directory(tmp_path):
    root = make_root(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    with pytest.raises(SystemExit) as info:
        seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root,
                           comparison_env("vdf", "2"), cwd=elsewhere)
    assert "working directory" in str(info.value)
    assert os.path.realpath(root) in str(info.value)
    assert not (elsewhere / "output" / ".scenario").exists()
    assert not (root / "experiments" / "results").exists()


def test_comparison_refuses_a_topology_script_from_another_checkout(tmp_path):
    """PROJECT_DIR=/new, cwd /new, script /old/...: the code would come from /old while the
    provenance names /new (F-19 review round 1, problem 2)."""
    root = make_root(tmp_path / "new", extra=(seed_render.CHECKER_REL,))
    old = tmp_path / "old checkout"
    old.mkdir()
    with pytest.raises(SystemExit) as info:
        seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", old,
                           comparison_env("vdf", "2"), project_dir=root, cwd=root)
    text = str(info.value)
    assert "topology script" in text and os.path.realpath(root) in text
    assert os.path.realpath(old) in text
    assert not (root / "output" / ".scenario").exists()
    assert not (root / "experiments" / "results").exists()


@pytest.mark.parametrize("how,source", [("env", "env"), ("cli", "cli")])
def test_comparison_manifest_records_the_resolved_paths(tmp_path, how, source):
    root = make_root(tmp_path / "with space")
    link = tmp_path / "link"
    link.symlink_to(root)
    kw = {"argv": ["--project-dir", str(link)]} if how == "cli" else {"project_dir": link}
    _, manifest = seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root,
                                     comparison_env("vdf", "2"), **kw)
    m = manifest_dict(manifest)
    assert m["host_project_dir"] == os.path.realpath(root)
    assert m["host_project_dir_source"] == source
    assert m["container_project_dir"] == MOUNT
    assert all(v[:1] == mounts(root) for v in seed_render.SHARED_FOLDERS.values())


def test_the_golden_default_renders_embed_no_host_path():
    text = (HERE / "seed_default_commands.json").read_text()
    assert not HOME_RE.search(text) and "/tmp/" not in text


# --- guard ---------------------------------------------------------------------------------

# The measurement path: the code that renders, drives, measures, calibrates and validates.
GUARDED = ("experiments/seed/", "experiments/scripts/", "scripts/", "src/")
# experiments/seed/README.md is an operating document (docs, not code).
EXCLUDED_FILES = {"experiments/seed/README.md"}
# O-13 (Part B): the Exp1-3 launchers no longer default to a developer venv, so no home
# path is allowed anywhere in the measurement path.
ALLOWED_LINES = set()


def _measurement_files():
    out = subprocess.run(["git", "-C", str(PROJECT_ROOT), "ls-files", "-z", "--cached",
                          "--others", "--exclude-standard"], check=True,
                         capture_output=True).stdout.decode().split("\0")
    return sorted(p for p in out if p.startswith(GUARDED) and p not in EXCLUDED_FILES
                  and p.endswith((".py", ".sh", ".json", ".yml", ".yaml"))
                  and (PROJECT_ROOT / p).is_file())


def test_no_home_directory_path_in_the_measurement_path():
    files = _measurement_files()
    assert "experiments/seed/topologies/vdf_seed_attack.py" in files and "experiments/seed/run_comparison.sh" in files
    hits = [f"{p}:{n}: {line.strip()}" for p in files
            for n, line in enumerate((PROJECT_ROOT / p).read_text(errors="replace")
                                     .splitlines(), 1)
            if HOME_RE.search(line) and (p, line.strip()) not in ALLOWED_LINES]
    assert hits == []
    for path, line in ALLOWED_LINES:      # an allowance that no longer matches is stale
        assert any(l.strip() == line for l in (PROJECT_ROOT / path).read_text().splitlines()), path


def test_the_guard_detects_a_home_path():
    assert HOME_RE.search("HOST_PROJECT_DIR = '" + "/home/" + "someone/DoS-VDF'")
    assert HOME_RE.search('SEED_PYTHON="' + "/Users/" + 'someone/venv/bin/python3"')
    assert not HOME_RE.search('EQUIX_LIB_DIR="${HOME}/.local/opt/equix/lib"')
    assert HOME_RE.search("/" + "root/.venv/bin/python3")
    assert HOME_RE.search("/mnt/c/" + "Users/someone/DoS-VDF")
    assert not HOME_RE.search("cg_root/x") and not HOME_RE.search("fs/rootfs/x")
