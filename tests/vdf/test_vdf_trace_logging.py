"""Tests for VDF research trace logging.

Verifies that:
- Normal VDF operations produce no stdout/stderr output.
- Research trace mode records values to a dedicated file when configured.
- Tracing is opt-in and does not activate by default.
- Repeated configuration is idempotent.
- CLI and environment variable configuration works with correct precedence.
- Traced values match the actual computed values.
"""

import inspect
import logging
import os
import re
from pathlib import Path

import pytest

from src.vdf import wesolowski_library as vdf_lib
from src.vdf._trace_config import configure_vdf_trace

_TRACE_LOGGER_NAME = "vdf.research_trace"

_TEST_PRIME_BITS = 32
_TEST_T = 10


class _CapturingHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(self.format(record))


def _all_text(handler):
    return "\n".join(handler.records)


@pytest.fixture(autouse=True)
def _restore_trace_logger():
    logger = logging.getLogger(_TRACE_LOGGER_NAME)
    original_handlers = list(logger.handlers)
    original_level = logger.level
    original_propagate = logger.propagate
    yield
    for h in list(logger.handlers):
        if h not in original_handlers:
            h.flush()
            h.close()
            logger.removeHandler(h)
    for h in list(logger.handlers):
        if getattr(h, "_vdf_trace_owned", False):
            h.flush()
            h.close()
            logger.removeHandler(h)
    logger.setLevel(original_level)
    logger.propagate = original_propagate


@pytest.fixture()
def vdf_params():
    N = vdf_lib.generate_rsa_modulus_for_setup(_TEST_PRIME_BITS)
    _, g, T = vdf_lib.generate_vdf_parameters(N, _TEST_T)
    return N, g, T


@pytest.fixture()
def vdf_full(vdf_params):
    N, g, T = vdf_params
    y = vdf_lib.evaluate_vdf(N, g, T)
    pi, l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
    return N, g, T, y, pi, l


# ---------------------------------------------------------------------------
# Test 1: Normal mode is silent
# ---------------------------------------------------------------------------


class TestNormalModeIsSilent:

    def test_generate_large_prime_silent(self, capsys):
        vdf_lib.generate_large_prime(_TEST_PRIME_BITS)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_evaluate_vdf_silent(self, capsys, vdf_params):
        N, g, T = vdf_params
        _ = capsys.readouterr()
        vdf_lib.evaluate_vdf(N, g, T)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_generate_proof_silent(self, capsys, vdf_params):
        N, g, T = vdf_params
        y = vdf_lib.evaluate_vdf(N, g, T)
        _ = capsys.readouterr()
        vdf_lib.generate_wesolowski_proof(N, g, T, y)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_verify_proof_silent(self, capsys, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        _ = capsys.readouterr()
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_no_trace_file_created(self, tmp_path, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        trace_path = tmp_path / "should_not_exist.log"
        vdf_lib.evaluate_vdf(N, g, T)
        vdf_lib.generate_wesolowski_proof(N, g, T, y)
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        assert not trace_path.exists()


# ---------------------------------------------------------------------------
# Test 2: Trace mode records research values
# ---------------------------------------------------------------------------


class TestTraceModeRecordsValues:

    def test_trace_file_created_and_nonempty(self, tmp_path, vdf_full):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T, y, pi, _ = vdf_full
        vdf_lib.evaluate_vdf(N, g, T)
        vdf_lib.generate_wesolowski_proof(N, g, T, y)
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        assert os.path.exists(trace_path)
        content = Path(trace_path).read_text(encoding="utf-8")
        assert len(content) > 0

    def test_evaluation_events_recorded(self, tmp_path, vdf_params):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert "Starting VDF evaluation" in content
        assert "VDF evaluation finished" in content

    def test_proof_generation_events_recorded(self, tmp_path, vdf_params):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T = vdf_params
        y = vdf_lib.evaluate_vdf(N, g, T)
        vdf_lib.generate_wesolowski_proof(N, g, T, y)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert "Generating Wesolowski proof" in content
        assert "Challenge prime l:" in content
        assert "Computing proof pi" in content
        assert "Proof generation finished" in content

    def test_verification_events_recorded(self, tmp_path, vdf_full):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T, y, pi, _ = vdf_full
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert "Verifying Wesolowski proof" in content
        assert "Regenerated challenge prime l:" in content
        assert "Remainder r:" in content
        assert "Calculated Check Value:" in content
        assert "Received VDF Output (y):" in content
        assert "Verification successful" in content

    def test_no_stdout_when_tracing(self, capsys, tmp_path, vdf_full):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T, y, pi, _ = vdf_full
        _ = capsys.readouterr()
        vdf_lib.evaluate_vdf(N, g, T)
        vdf_lib.generate_wesolowski_proof(N, g, T, y)
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == ""

    def test_no_duplicate_records(self, tmp_path, vdf_params):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert content.count("VDF evaluation finished") == 1


# ---------------------------------------------------------------------------
# Test 3: Trace mode is opt-in
# ---------------------------------------------------------------------------


class TestTraceModeIsOptIn:

    def test_no_handlers_by_default(self):
        logger = logging.getLogger(_TRACE_LOGGER_NAME)
        owned = [h for h in logger.handlers
                 if getattr(h, "_vdf_trace_owned", False)]
        assert len(owned) == 0

    def test_no_files_without_configuration(self, tmp_path, vdf_params):
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        files = list(tmp_path.iterdir())
        assert len(files) == 0

    def test_no_propagation_to_root(self, vdf_params):
        root = logging.getLogger()
        original_level = root.level
        cap = _CapturingHandler()
        root.addHandler(cap)
        root.setLevel(logging.DEBUG)
        try:
            N, g, T = vdf_params
            y = vdf_lib.evaluate_vdf(N, g, T)
            vdf_lib.generate_wesolowski_proof(N, g, T, y)
            trace_leaked = [r for r in cap.records if "vdf.research_trace" in r]
            assert len(trace_leaked) == 0
        finally:
            root.removeHandler(cap)
            root.setLevel(original_level)

    def test_library_does_not_configure_logging(self):
        source = inspect.getsource(vdf_lib)
        assert "basicConfig" not in source
        assert "FileHandler" not in source
        assert "addHandler" not in source


# ---------------------------------------------------------------------------
# Test 4: Repeated configuration is safe (idempotency)
# ---------------------------------------------------------------------------


class TestConfigureIdempotency:

    def test_same_path_no_duplicate_handlers(self, tmp_path):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        configure_vdf_trace(trace_path=trace_path)
        logger = logging.getLogger(_TRACE_LOGGER_NAME)
        owned = [h for h in logger.handlers
                 if getattr(h, "_vdf_trace_owned", False)]
        assert len(owned) == 1

    def test_same_path_no_duplicate_records(self, tmp_path, vdf_params):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        configure_vdf_trace(trace_path=trace_path)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert content.count("VDF evaluation finished") == 1

    def test_different_path_replaces_handler(self, tmp_path, vdf_params):
        path1 = str(tmp_path / "trace1.log")
        path2 = str(tmp_path / "trace2.log")
        configure_vdf_trace(trace_path=path1)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()

        configure_vdf_trace(trace_path=path2)
        logger = logging.getLogger(_TRACE_LOGGER_NAME)
        owned = [h for h in logger.handlers
                 if getattr(h, "_vdf_trace_owned", False)]
        assert len(owned) == 1

        vdf_lib.evaluate_vdf(N, g, T)
        logger.handlers[0].flush()

        content1 = Path(path1).read_text(encoding="utf-8")
        content2 = Path(path2).read_text(encoding="utf-8")
        assert content1.count("VDF evaluation finished") == 1
        assert content2.count("VDF evaluation finished") == 1


# ---------------------------------------------------------------------------
# Test 5: CLI and environment configuration
# ---------------------------------------------------------------------------


class TestCLIAndEnvConfig:

    def test_explicit_path(self, tmp_path, vdf_params):
        trace_path = str(tmp_path / "explicit.log")
        configure_vdf_trace(trace_path=trace_path)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        assert os.path.exists(trace_path)
        content = Path(trace_path).read_text(encoding="utf-8")
        assert "VDF evaluation finished" in content

    def test_env_var_fallback(self, tmp_path, monkeypatch, vdf_params):
        env_path = str(tmp_path / "env.log")
        monkeypatch.setenv("VDF_TRACE_FILE", env_path)
        configure_vdf_trace(trace_path=None)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        assert os.path.exists(env_path)

    def test_cli_takes_precedence_over_env(self, tmp_path, monkeypatch, vdf_params):
        cli_path = str(tmp_path / "cli.log")
        env_path = str(tmp_path / "env.log")
        monkeypatch.setenv("VDF_TRACE_FILE", env_path)
        configure_vdf_trace(trace_path=cli_path)
        N, g, T = vdf_params
        vdf_lib.evaluate_vdf(N, g, T)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        assert os.path.exists(cli_path)
        assert not os.path.exists(env_path)

    def test_no_env_no_path_disables(self, monkeypatch):
        monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
        configure_vdf_trace(trace_path=None)
        logger = logging.getLogger(_TRACE_LOGGER_NAME)
        owned = [h for h in logger.handlers
                 if getattr(h, "_vdf_trace_owned", False)]
        assert len(owned) == 0

    def test_empty_string_raises(self):
        with pytest.raises(ValueError, match="must not be empty"):
            configure_vdf_trace(trace_path="")

    def test_empty_env_var_raises(self, monkeypatch):
        monkeypatch.setenv("VDF_TRACE_FILE", "")
        with pytest.raises(ValueError, match="must not be empty"):
            configure_vdf_trace(trace_path=None)


# ---------------------------------------------------------------------------
# Test 6: Trace data matches computed values
# ---------------------------------------------------------------------------


class TestTraceDataMatchesValues:

    def _get_trace_content(self, tmp_path, vdf_fn):
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        result = vdf_fn()
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        return content, result

    def test_logged_t_matches_input(self, tmp_path, vdf_params):
        N, g, T = vdf_params

        def run():
            return vdf_lib.evaluate_vdf(N, g, T)

        content, _ = self._get_trace_content(tmp_path, run)
        assert f"Starting VDF evaluation for T={T}" in content

    def test_logged_y_matches_output(self, tmp_path, vdf_params):
        N, g, T = vdf_params

        def run():
            y = vdf_lib.evaluate_vdf(N, g, T)
            vdf_lib.verify_wesolowski_proof(
                N, g, T, y,
                vdf_lib.generate_wesolowski_proof(N, g, T, y)[0],
            )
            return y

        content, y = self._get_trace_content(tmp_path, run)
        assert f"Received VDF Output (y): {y}" in content

    def test_valid_verification_logged_as_successful(self, tmp_path, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        result = vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert result is True
        assert "Verification successful: Proof is valid." in content

    def test_invalid_verification_logged_as_failed(self, tmp_path, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        result = vdf_lib.verify_wesolowski_proof(N, g, T, y + 1, pi)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")
        assert result is False
        assert "Verification FAILED: Proof is invalid." in content

    def test_remainder_r_in_valid_range(self, tmp_path, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")

        l_match = re.search(r"Regenerated challenge prime l: (\d+)", content)
        r_match = re.search(r"Remainder r: (\d+)", content)
        assert l_match is not None
        assert r_match is not None
        l_val = int(l_match.group(1))
        r_val = int(r_match.group(1))
        assert 0 <= r_val < l_val

    def test_check_value_equals_y_on_valid_proof(self, tmp_path, vdf_full):
        N, g, T, y, pi, _ = vdf_full
        trace_path = str(tmp_path / "trace.log")
        configure_vdf_trace(trace_path=trace_path)
        result = vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
        assert result is True
        logging.getLogger(_TRACE_LOGGER_NAME).handlers[0].flush()
        content = Path(trace_path).read_text(encoding="utf-8")

        cv_match = re.search(r"Calculated Check Value: (\d+)", content)
        y_match = re.search(r"Received VDF Output \(y\): (\d+)", content)
        assert cv_match is not None
        assert y_match is not None
        assert int(cv_match.group(1)) == int(y_match.group(1))
