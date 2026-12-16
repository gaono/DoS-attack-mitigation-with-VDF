"""experiments/seed/tools/cgroup_monitor.py: the host-side cgroup v2 sampler of owner decision
D-3 (no docker exec, no docker stats, no sudo), on a fake cgroup tree.

Each test runs the sampler as a subprocess against files under tmp_path; a fake
``docker`` executable on PATH answers ``docker inspect`` for the name resolution test. The
NEW-1 tests at the end drive the CSV helpers on files they write themselves.
"""

import builtins
import csv
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SCRIPT = PROJECT_ROOT / "experiments" / "seed" / "tools" / "cgroup_monitor.py"
COLUMNS = ["sample_index", "monotonic_ns", "timestamp_utc", "container", "cpu_usage_usec",
           "cpu_user_usec", "cpu_system_usec", "nr_throttled", "memory_current_bytes",
           "memory_peak_bytes", "anon_bytes", "file_bytes", "pids"]
ID_A, ID_B = "a" * 64, "b" * 64


def scope(root, cid, usage=1000, current=4096, peak=8192, pids=3):
    d = root / "system.slice" / f"docker-{cid}.scope"
    d.mkdir(parents=True, exist_ok=True)
    (d / "cpu.stat").write_text(f"usage_usec {usage}\nuser_usec {usage - 100}\n"
                                f"system_usec 100\nnr_periods 0\nnr_throttled 0\n"
                                f"throttled_usec 0\n")
    (d / "memory.current").write_text(f"{current}\n")
    (d / "memory.peak").write_text(f"{peak}\n")
    (d / "memory.stat").write_text("anon 2048\nfile 1024\nkernel 512\n")
    (d / "pids.current").write_text(f"{pids}\n")
    return d


def start(tmp_path, *args, env=None):
    out = tmp_path / "monitor.csv"
    proc = subprocess.Popen([sys.executable, str(SCRIPT), "--output", str(out),
                             "--interval", "0.05", "--cgroup-root", str(tmp_path / "cg"),
                             *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)
    return proc, out


def stop(proc, timeout=10):
    proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=timeout)
    return proc.returncode, out, err


def rows(path):
    """The monitor CSV's finished rows (NEW-1): one read, and only the lines that end in a
    newline. The monitor creates the file empty and writes it while the tests poll it; a
    csv.DictReader on the open file read it twice, so a header written in between came
    back as a row without field names (TypeError)."""
    with open(path, newline="") as fh:
        text = fh.read()
    return list(csv.DictReader(io.StringIO(text[:text.rfind("\n") + 1], newline="")))


def wait_rows(path, n, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and len(rows(path)) >= n:
            return
        time.sleep(0.05)
    raise AssertionError(f"fewer than {n} rows in {path}")


def test_samples_every_container_with_a_monotonic_index(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A, usage=5000, current=111, peak=222, pids=4)
    scope(cg, ID_B)
    proc, out = start(tmp_path, "--container", f"vdf-server={ID_A}",
                      "--container", f"attacker-1={ID_B}")
    wait_rows(out, 8)
    code, _o, err = stop(proc)
    assert code == 0, err
    with open(out, newline="") as fh:
        assert next(csv.reader(fh)) == COLUMNS
    data = rows(out)
    server = [r for r in data if r["container"] == "vdf-server"]
    indices = [int(r["sample_index"]) for r in server]
    assert indices == list(range(1, len(indices) + 1))
    assert {r["container"] for r in data} == {"vdf-server", "attacker-1"}
    r = server[0]
    assert (r["cpu_usage_usec"], r["cpu_user_usec"], r["cpu_system_usec"], r["nr_throttled"]) \
        == ("5000", "4900", "100", "0")
    assert (r["memory_current_bytes"], r["memory_peak_bytes"], r["anon_bytes"],
            r["file_bytes"], r["pids"]) == ("111", "222", "2048", "1024", "4")
    assert r["timestamp_utc"].endswith("Z")
    mono = [int(x["monotonic_ns"]) for x in server]
    assert mono == sorted(mono)
    meta = json.loads(out.with_suffix(".csv.meta.json").read_text())
    assert meta["stop_reason"] == "sigterm" and meta["samples"] == len(indices)
    assert meta["containers"]["vdf-server"]["cgroup"].endswith(f"docker-{ID_A}.scope")


def test_a_read_error_stops_the_monitor_loudly_and_never_writes_zero(tmp_path):
    cg = tmp_path / "cg"
    d = scope(cg, ID_A)
    proc, out = start(tmp_path, "--container", f"vdf-server={ID_A}")
    wait_rows(out, 2)
    (d / "memory.peak").unlink()
    code, _o, err = proc.wait(timeout=10), None, proc.stderr.read()
    assert code != 0 and "memory.peak" in err
    data = rows(out)
    assert data and all(r["memory_peak_bytes"] not in ("", "0") for r in data)
    meta = json.loads(out.with_suffix(".csv.meta.json").read_text())
    assert meta["stop_reason"].startswith("read_error")


def test_an_unknown_scope_is_refused_at_start(tmp_path):
    (tmp_path / "cg").mkdir()
    proc, out = start(tmp_path, "--container", f"vdf-server={ID_A}")
    code = proc.wait(timeout=10)
    assert code != 0 and "vdf-server" in proc.stderr.read()


def test_names_resolve_through_docker_inspect(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "docker"
    fake.write_text("#!/bin/sh\n"
                    f'[ "$1 $2 $3" = "inspect --format {{{{.Id}}}}" ] && [ "$4" = "srv" ] '
                    f"&& echo {ID_A} && exit 0\nexit 1\n")
    fake.chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}")
    proc, out = start(tmp_path, "--container", "srv", env=env)
    wait_rows(out, 2)
    code, _o, err = stop(proc)
    assert code == 0, err
    assert rows(out)[0]["container"] == "srv"


def test_the_monitor_pins_itself_to_the_requested_core(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A)
    core = min(os.sched_getaffinity(0))
    proc, out = start(tmp_path, "--container", f"vdf-server={ID_A}", "--core", str(core))
    wait_rows(out, 1)
    code, _o, err = stop(proc)
    assert code == 0, err
    meta = json.loads(out.with_suffix(".csv.meta.json").read_text())
    assert meta["affinity"] == [core]


def test_an_unavailable_core_is_refused(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A)
    proc, _out = start(tmp_path, "--container", f"vdf-server={ID_A}", "--core", "4096")
    assert proc.wait(timeout=10) != 0 and "core" in proc.stderr.read()


@pytest.mark.parametrize("args", [[], ["--container", "=x"]])
def test_bad_arguments_are_refused(tmp_path, args):
    proc, _out = start(tmp_path, *args)
    assert proc.wait(timeout=10) != 0


# --- docs/plan_multihost.md C3 (E10): observed cpusets and per-CPU accounting ------------

CPU_STAT_COLUMNS = ["sample_index", "monotonic_ns", "timestamp_utc", "cpu", "user", "nice",
                    "system", "idle", "iowait", "irq", "softirq", "steal", "guest",
                    "guest_nice"]


def proc_stat(root, cpus):
    """A fake /proc/stat: the aggregate line, one line per cpu, then other counters."""
    root.mkdir(parents=True, exist_ok=True)
    lines = ["cpu  10 0 10 100 0 0 0 0 0 0"]
    lines += [f"cpu{c} {c + 1} 0 {c + 2} 50 1 2 3 4 0 0" for c in cpus]
    (root / "stat").write_text("\n".join(lines + ["intr 1 2", "ctxt 3", "btime 4"]) + "\n")
    return root


def test_the_meta_records_each_containers_effective_cpuset(tmp_path):
    cg = tmp_path / "cg"
    (scope(cg, ID_A) / "cpuset.cpus.effective").write_text("2-3\n")
    scope(cg, ID_B)                                            # no cpuset file: unobserved
    proc, out = start(tmp_path, "--container", f"attacker-1={ID_A}",
                      "--container", f"vdf-server={ID_B}")
    wait_rows(out, 2)
    code, _o, err = stop(proc)
    assert code == 0, err
    meta = json.loads(out.with_suffix(".csv.meta.json").read_text())
    assert meta["containers"]["attacker-1"]["cpuset_effective"] == "2-3"
    assert meta["containers"]["vdf-server"]["cpuset_effective"] is None
    assert meta["cpu_stat"] is None


def test_per_cpu_stat_rows_are_written_every_tick(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A)
    proc_root = proc_stat(tmp_path / "proc", [0, 1])
    cpu_out = tmp_path / "cpu-stats.csv"
    proc, out = start(tmp_path, "--container", f"vdf-server={ID_A}",
                      "--cpu-stat-output", str(cpu_out), "--proc-root", str(proc_root))
    wait_rows(cpu_out, 4)
    code, _o, err = stop(proc)
    assert code == 0, err
    with open(cpu_out, newline="") as fh:
        assert next(csv.reader(fh)) == CPU_STAT_COLUMNS
    data = rows(cpu_out)
    assert [r["cpu"] for r in data[:2]] == ["0", "1"]
    assert [r["sample_index"] for r in data[:4]] == ["1", "1", "2", "2"]
    first = data[1]
    assert [first[c] for c in CPU_STAT_COLUMNS[4:]] == ["2", "0", "3", "50", "1", "2", "3", "4",
                                                        "0", "0"]
    server = rows(out)
    assert {r["sample_index"] for r in server} <= {r["sample_index"] for r in data}
    meta = json.loads(out.with_suffix(".csv.meta.json").read_text())
    assert meta["cpu_stat"] == {"output": str(cpu_out), "columns": CPU_STAT_COLUMNS,
                                "proc_root": str(proc_root)}


def test_cpu_stat_on_host():
    """I5 (docs/plan_multihost.md 14.3): the per-CPU sampling reads this host's real
    /proc/stat: one well-formed row per online cpu, every field a non-negative integer."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("cgroup_monitor", SCRIPT)
    cgroup_monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cgroup_monitor)
    sampled = cgroup_monitor.sample_cpu_stat("/proc/stat")
    cpus = [cpu for cpu, _values in sampled]
    assert cpus and cpus == sorted(set(cpus))
    with open("/sys/devices/system/cpu/online") as fh:
        online = set()
        for part in fh.read().strip().split(","):
            lo, _, hi = part.partition("-")
            online.update(range(int(lo), int(hi or lo) + 1))
    assert set(cpus) == online
    assert all(len(values) == len(CPU_STAT_COLUMNS) - 4 and min(values) >= 0
               for _cpu, values in sampled)


def test_a_malformed_proc_stat_stops_the_monitor_loudly(tmp_path):
    cg = tmp_path / "cg"
    scope(cg, ID_A)
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    (proc_root / "stat").write_text("cpu  1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3\n")
    proc, _out = start(tmp_path, "--container", f"vdf-server={ID_A}",
                       "--cpu-stat-output", str(tmp_path / "cpu.csv"),
                       "--proc-root", str(proc_root))
    code = proc.wait(timeout=10)
    assert code == 3 and "stat" in proc.stderr.read()


# --- NEW-1 (fix round 2026-10-19): the tests never read a partial monitor CSV -----------

ROW_1 = ["1", "1000", "2026-10-19T21:13:16.000000Z", "vdf-server", "5000", "4900", "100", "0",
         "111", "222", "2048", "1024", "4"]
ROW_2 = ["2", "2000", "2026-10-19T21:13:17.000000Z", "vdf-server", "5100", "5000", "100", "0",
         "112", "222", "2048", "1024", "4"]


def csv_line(fields):
    """One line as the monitor's csv.writer writes it."""
    buf = io.StringIO()
    csv.writer(buf).writerow(fields)
    return buf.getvalue()


class HeaderLandsAtFirstEof:
    """A read handle on the CSV the monitor has just created, still empty: the first time a
    read finds nothing more, the monitor writes its header line at that instant (the
    interleaving of the round's suite 055, made deterministic)."""

    def __init__(self, path):
        self.path, self.landed = path, False
        self.fh = builtins.open(path, newline="")

    def _eof(self):
        if not self.landed:
            self.landed = True
            with builtins.open(self.path, "a", newline="") as fh:
                fh.write(csv_line(COLUMNS))

    def read(self, size=-1):
        data = self.fh.read(size)
        if not data:
            self._eof()
        return data

    def readline(self, size=-1):
        line = self.fh.readline(size)
        if not line:
            self._eof()
        return line

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.fh.close()


def test_a_header_that_lands_between_two_reads_is_never_a_row(tmp_path, monkeypatch):
    """Suite 055: a reader that found the new CSV empty and then met the header line took
    it for a row without field names (TypeError). rows() gives no row and no error until
    the header is whole, then each row once its line is."""
    out = tmp_path / "monitor.csv"
    out.write_bytes(b"")                                    # the monitor's open(output, "w")
    with monkeypatch.context() as m:
        m.setitem(globals(), "open", lambda file, *_a, **_k: HeaderLandsAtFirstEof(file))
        assert rows(out) == []
    assert out.read_bytes() == csv_line(COLUMNS).encode()   # the header landed mid-read
    assert rows(out) == []
    with open(out, "a", newline="") as fh:
        fh.write(csv_line(ROW_1))
    assert rows(out) == [dict(zip(COLUMNS, ROW_1))]


def test_a_row_the_monitor_has_not_finished_is_never_read(tmp_path):
    """A line without its line end is no row yet; it counts once the monitor ends it."""
    out = tmp_path / "monitor.csv"
    second = csv_line(ROW_2)
    out.write_bytes((csv_line(COLUMNS) + csv_line(ROW_1) + second[:20]).encode())
    assert rows(out) == [dict(zip(COLUMNS, ROW_1))]
    with open(out, "a", newline="") as fh:
        fh.write(second[20:])
    assert rows(out) == [dict(zip(COLUMNS, ROW_1)), dict(zip(COLUMNS, ROW_2))]


# --- plan §9: Slurm step cgroups have no pids controller (--pids-source cgroup.threads) ---------

def step_leaf(root):
    """A Slurm step's task leaf as cluster-l40 has it: no pids.current, three threads."""
    d = root / "cg" / "system.slice" / "cluster-l40_slurmstepd.scope" / "job_495" / "step_1" / \
        "user" / "task_special"
    d.mkdir(parents=True)
    (d / "cpu.stat").write_text("usage_usec 1000\nuser_usec 900\nsystem_usec 100\n"
                                "nr_periods 0\nnr_throttled 0\nthrottled_usec 0\n")
    (d / "memory.current").write_text("4096\n")
    (d / "memory.peak").write_text("8192\n")
    (d / "memory.stat").write_text("anon 2048\nfile 1024\n")
    (d / "cgroup.threads").write_text("11\n12\n13\n")
    return "/system.slice/cluster-l40_slurmstepd.scope/job_495/step_1/user/task_special"


def test_the_pids_column_can_count_cgroup_threads(tmp_path):
    rel = step_leaf(tmp_path)
    proc, out = start(tmp_path, "--cgroup", f"srv={rel}", "--pids-source", "cgroup.threads")
    wait_rows(out, 2)
    code, _out, err = stop(proc)
    assert code == 0, err
    assert {r["pids"] for r in rows(out)} == {"3"}
    meta = json.loads((tmp_path / "monitor.csv.meta.json").read_text())
    assert meta["pids_source"] == "cgroup.threads"


def test_the_default_pids_source_still_needs_pids_current(tmp_path):
    """No silent fallback: a step leaf without pids.current is a read error by default, and the
    default meta names no pids source."""
    rel = step_leaf(tmp_path)
    proc, _out = start(tmp_path, "--cgroup", f"srv={rel}")
    code, _o, err = proc.wait(timeout=10), *proc.communicate(timeout=10)
    assert code == 3 and "pids.current" in err
    assert "pids_source" not in json.loads((tmp_path / "monitor.csv.meta.json").read_text())
