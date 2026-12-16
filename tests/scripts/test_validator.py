"""Tests for the single-run validator.

Covers: structured output contract, deterministic reason precedence,
manifest validation, parameter validation, configuration_id recomputation,
logging confound check, artifact checks, and expectation-based mismatches.
"""
import csv
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.manifest import (
    compute_configuration_id,
    fingerprint_params,
)
from scripts.split.validate_split_run import validate_run

CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")


def _make_manifest(**overrides):
    fp = fingerprint_params(CANONICAL_PARAMS)
    m = {
        "schema_version": 1,
        "experiment_type": "accumulation",
        "selector_mode": "stateful",
        "protocol_mode": "split",
        "run_id": "test_001",
        "fixed_t": 1000,
        "base_t": 1000,
        "max_pending": 10000,
        "pending_ttl": 900,
        "growth_model": "constant",
        "max_conn": 5,
        "window": 60,
        "hold_time": 0,
        "metrics_interval": 5,
        "legit_count": 3,
        "legit_interval": 3,
        "legit_jitter": 0.1,
        "attack_count": 0,
        "attack_interval": 0.5,
        "attack_jitter": 0.1,
        "warmup_secs": 30,
        "grace_secs": 10,
        "seed": 42,
        "record_lists": "off",
        "timestamp_utc": "2026-08-23T00:00:00Z",
        "params_file": CANONICAL_PARAMS,
        "params_sha256": fp["sha256"],
        "params_modulus_bits": fp["modulus_bits"],
        "params_decimal_digits": fp["decimal_digits"],
        "repo_revision": "a" * 40,
    }
    m.update(overrides)
    m["configuration_id"] = compute_configuration_id(m)
    return m


DEFAULT_METRIC_ROW = {
    "pending_current": "0", "pending_peak": "0",
    "pending_capacity_rejections": "0", "pending_expired": "0",
    "stale_token": "0", "physical_connections": None,
    "start_list_len": "0", "end_list_len": "0", "ts_monotonic": "101.0",
}

GRACEFUL_TERMINATION = {
    "sigterm_sent": True, "sigterm_ts_monotonic": 100.0, "sigkill_used": False,
    "server_exit_code": 0, "termination_line_present": True,
    "drained_joined": 0, "drained_total": 0, "drain_complete": True,
    "output_complete": True, "metrics_rows_written": 1,
    "metrics_row_after_sigterm": True, "final_snapshot_evidence": True,
    "graceful": True,
}


def _write_research_run(tmpdir, manifest=None, legit_records=None,
                        attack_records=None, metrics_rows=None, probes=1,
                        docker_rows=2, termination=None, readiness=None,
                        write_streams=True, write_docker=True,
                        write_run_status=True):
    """Write a complete, internally consistent synthetic research run.

    Counts reconcile: physical_connections == probes + client connections,
    start/end rows == physical_connections, eof_before_frame rows == probes.
    """
    if manifest is None:
        manifest = _make_manifest()
    legit_count = manifest.get("legit_count", 0)
    attack_count = manifest.get("attack_count", 0)
    if legit_records is None:
        legit_records = [{"outcome": "completed_granted", "issue_ts_wall": float(i),
                          "phase_b_open_ts": None} for i in range(legit_count)]
    if attack_records is None:
        attack_records = [{"outcome": "abandoned", "phase_b_open_ts": None}
                          for _ in range(attack_count)]

    def _conns(recs):
        return sum(1 + (1 if r.get("phase_b_open_ts") is not None else 0)
                   for r in recs if r.get("outcome") != "connection_refused")

    physical = probes + _conns(legit_records) + _conns(attack_records)

    with open(os.path.join(tmpdir, "manifest.json"), "w") as f:
        json.dump(manifest, f)
    with open(os.path.join(tmpdir, "legit_client.jsonl"), "w") as f:
        for r in legit_records:
            json.dump(r, f)
            f.write("\n")
    if attack_count > 0 or attack_records:
        with open(os.path.join(tmpdir, "attacker_client.jsonl"), "w") as f:
            for r in attack_records:
                json.dump(r, f)
                f.write("\n")

    if metrics_rows is None:
        metrics_rows = [dict(DEFAULT_METRIC_ROW)]
    rows = []
    for r in metrics_rows:
        row = dict(DEFAULT_METRIC_ROW)
        row.update(r)
        if row.get("physical_connections") is None:
            row["physical_connections"] = str(physical)
        rows.append(row)
    _write_metrics(tmpdir, rows=rows)

    if write_streams:
        with open(os.path.join(tmpdir, "connections_start.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["schema_version", "connection_id", "Timestamp", "IP",
                        "connection_classification"])
            for i in range(physical):
                w.writerow(["2", i, 1.0 + i, "127.0.0.1", "pending"])
        with open(os.path.join(tmpdir, "connections_end_sorted.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["schema_version", "connection_id", "Timestamp", "IP",
                        "connection_classification", "Status"])
            for i in range(physical):
                cls = "eof_before_frame" if i < probes else "phase_a"
                w.writerow(["2", i, 2.0 + i, "127.0.0.1", cls, "Disconnected"])

    if write_docker:
        with open(os.path.join(tmpdir, "docker-stats.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["sample_index", "monotonic_ns", "timestamp_utc",
                        "cpu_percent", "memory_used_bytes"])
            for i in range(docker_rows):
                w.writerow([i + 1, 1000 + i, "2026-08-23T00:00:00Z", "0.1", "1024"])

    if write_run_status:
        rs = {
            "schema_version": 1, "run_id": manifest.get("run_id"),
            "execution_outcome": "EXECUTION_SUCCEEDED",
            "termination": termination if termination is not None
            else dict(GRACEFUL_TERMINATION),
            "readiness": readiness if readiness is not None
            else {"readiness_probe_successes": probes},
        }
        with open(os.path.join(tmpdir, "run_status.json"), "w") as f:
            json.dump(rs, f)
    return manifest


def _write_valid_run(tmpdir, manifest=None, legit_count=3):
    if manifest is None:
        manifest = _make_manifest(legit_count=legit_count)
    return _write_research_run(tmpdir, manifest=manifest)


def _write_metrics(tmpdir, rows=None):
    path = os.path.join(tmpdir, "server_metrics.csv")
    if rows is None:
        rows = [dict(DEFAULT_METRIC_ROW, physical_connections="0")]
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


class TestOutputContract(unittest.TestCase):

    def test_valid_run_structure(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")
            self.assertIsNone(result["reason_code"])
            self.assertIn("VALID", result["human_readable"])
            self.assertIsInstance(result["details"], list)

    def test_void_run_structure(self):
        with tempfile.TemporaryDirectory() as d:
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertIsNotNone(result["reason_code"])
            self.assertIsInstance(result["reason_code"], str)
            self.assertIn("VOID:", result["human_readable"])
            self.assertNotIn("RUN_VOID:", result["human_readable"])

    def test_result_serializes_to_json(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            serialized = json.dumps(result)
            loaded = json.loads(serialized)
            self.assertEqual(loaded, result)


class TestManifestValidation(unittest.TestCase):

    def test_missing_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MANIFEST_MISSING")

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "manifest.json"), "w") as f:
                f.write("{not valid json")
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MANIFEST_MALFORMED")

    def test_non_object_json(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump([1, 2, 3], f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MANIFEST_MALFORMED")

    def test_unsupported_schema_version(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["schema_version"] = 999
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "UNSUPPORTED_SCHEMA_VERSION")

    def test_missing_schema_version(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["schema_version"]
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "UNSUPPORTED_SCHEMA_VERSION")

    def test_missing_required_field(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["selector_mode"]
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MISSING_REQUIRED_FIELD")

    def test_invalid_field_format(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["params_sha256"] = "too_short"
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "INVALID_FIELD_FORMAT")

    def test_invalid_growth_model_vocabulary(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(growth_model="unknown_model")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "INVALID_FIELD_FORMAT")


class TestParameterValidation(unittest.TestCase):

    def test_parameter_file_missing(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(params_file="/nonexistent/file.txt")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_FILE_MISSING")

    def test_parameter_sha256_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(params_sha256="b" * 64)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_SHA256_MISMATCH")

    def test_parameter_modulus_bits_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(params_modulus_bits=1024)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_MODULUS_BITS_MISMATCH")

    def test_parameter_digits_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(params_decimal_digits=100)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_DIGITS_MISMATCH")

    def test_parameter_file_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            bad_params = os.path.join(d, "bad_params.txt")
            with open(bad_params, "w") as f:
                f.write("not_a_number\n2\n")
            m = _make_manifest(params_file=bad_params)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_FILE_MALFORMED")


class TestRevisionValidation(unittest.TestCase):

    def test_empty_revision(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MISSING")

    def test_short_revision(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="abc123")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MALFORMED")


class TestConfigurationIdRecomputation(unittest.TestCase):

    def test_correct_id_passes(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")

    def test_tampered_id_produces_void(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=3)
            m["configuration_id"] = "f" * 64
            _write_valid_run(d, manifest=m)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "CONFIGURATION_ID_MISMATCH")


class TestLoggingConfound(unittest.TestCase):

    def test_nonzero_start_list_len_produces_void(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, record_lists="off")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            _write_metrics(d, rows=[
                {"pending_current": "0", "pending_peak": "0",
                 "pending_capacity_rejections": "0",
                 "start_list_len": "5", "end_list_len": "0"},
            ])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "CONNECTION_RECORD_MEMORY_CONFOUND")

    def test_nonzero_end_list_len_produces_void(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, record_lists="off")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            _write_metrics(d, rows=[
                {"pending_current": "0", "pending_peak": "0",
                 "pending_capacity_rejections": "0",
                 "start_list_len": "0", "end_list_len": "3"},
            ])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "CONNECTION_RECORD_MEMORY_CONFOUND")

    def test_all_zero_passes_confound(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")

    def test_record_lists_full_research_run_is_void(self):
        """A research run (the default) recorded with full mode must never
        be RUN_VALID, regardless of the observed list lengths."""
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, record_lists="full")
            _write_research_run(d, manifest=m, metrics_rows=[
                {"start_list_len": "0", "end_list_len": "0"}])
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "RECORD_LISTS_MODE_MISMATCH")
            self.assertEqual(result["details"][0]["status"], "invalid_research_mode")

    def test_record_lists_full_non_research_fixture_not_applicable(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, record_lists="full")
            _write_research_run(d, manifest=m, metrics_rows=[
                {"start_list_len": "5", "end_list_len": "10"}],
                write_streams=False, write_docker=False, write_run_status=False)
            result = validate_run(d, expectations={"research_run": False})
            self.assertEqual(result["structured_status"], "RUN_VALID")
            self.assertFalse(result["research_run"])
            self.assertIn("non-research", result["human_readable"])
            confound = [x for x in result["details"] if isinstance(x, dict)
                        and x.get("check") == "connection_record_memory_confound"][0]
            self.assertEqual(confound["status"], "not_applicable")
            self.assertEqual(confound["max_start_list_len"], 5)
            self.assertEqual(confound["max_end_list_len"], 10)

    def test_nonzero_first_row_void(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1), metrics_rows=[
                {"start_list_len": "1", "end_list_len": "0"},
                {"start_list_len": "0", "end_list_len": "0"}])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "CONNECTION_RECORD_MEMORY_CONFOUND")
            self.assertEqual(result["details"][0]["row"], 0)

    def test_intermediate_nonzero_hidden_by_final_zero_is_still_void(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1), metrics_rows=[
                {"start_list_len": "0", "end_list_len": "0"},
                {"start_list_len": "0", "end_list_len": "7"},
                {"start_list_len": "0", "end_list_len": "0"}])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "CONNECTION_RECORD_MEMORY_CONFOUND")
            self.assertEqual(result["details"][0]["row"], 1)
            self.assertEqual(result["details"][0]["status"], "failed")

    def test_missing_list_fields_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1))
            with open(os.path.join(d, "server_metrics.csv"), "w") as f:
                f.write("pending_current,physical_connections\n0,2\n")
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SERVER_METRICS_MALFORMED")

    def test_malformed_list_value(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1), metrics_rows=[
                {"start_list_len": "zero", "end_list_len": "0"}])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SERVER_METRICS_MALFORMED")

    def test_missing_record_lists_mode(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1)
            del m["record_lists"]
            m["configuration_id"] = compute_configuration_id(m)
            _write_research_run(d, manifest=m)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MISSING_REQUIRED_FIELD")
            self.assertEqual(result["details"][0]["field"], "record_lists")

    def test_malformed_record_lists_mode(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1, record_lists="sometimes"))
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "INVALID_FIELD_FORMAT")

    def test_structured_passed_detail(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=2), metrics_rows=[
                {"start_list_len": "0", "end_list_len": "0"},
                {"start_list_len": "0", "end_list_len": "0"}])
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")
            self.assertTrue(result["research_run"])
            confound = [x for x in result["details"] if isinstance(x, dict)
                        and x.get("check") == "connection_record_memory_confound"][0]
            self.assertEqual(confound["status"], "passed")
            self.assertEqual(confound["rows"], 2)
            self.assertEqual(confound["max_start_list_len"], 0)
            mode = [x for x in result["details"] if isinstance(x, dict)
                    and x.get("check") == "record_lists_mode"][0]
            self.assertEqual(mode["status"], "passed")

    def test_expected_record_lists_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1))
            result = validate_run(d, expectations={"record_lists": "full",
                                                   "research_run": False})
            self.assertEqual(result["reason_code"], "RECORD_LISTS_MODE_MISMATCH")


class TestExpectationMismatch(unittest.TestCase):

    def test_growth_model_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d, expectations={"growth_model": "linear"})
            self.assertEqual(result["reason_code"], "GROWTH_MODEL_MISMATCH")

    def test_base_t_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d, expectations={"base_t": 999999})
            self.assertEqual(result["reason_code"], "BASE_T_MISMATCH")

    def test_selector_mode_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d, expectations={"selector_mode": "stateless"})
            self.assertEqual(result["reason_code"], "SELECTOR_MODE_MISMATCH")

    def test_no_expectation_skips_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")


class TestMetricsValidation(unittest.TestCase):

    def test_missing_metrics_csv(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=0)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SERVER_METRICS_MISSING")

    def test_empty_metrics_csv(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=0)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            with open(os.path.join(d, "server_metrics.csv"), "w") as f:
                f.write("pending_current,pending_peak\n")
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SERVER_METRICS_MALFORMED")


class TestArtifactCounts(unittest.TestCase):

    def test_legit_count_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=5, attack_count=0)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            _write_metrics(d)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "LEGIT_COUNT_MISMATCH")

    def test_attack_count_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=5)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            _write_metrics(d)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "ATTACK_COUNT_MISMATCH")


class TestExperimentSpecific(unittest.TestCase):

    def test_accumulation_unexpected_capacity_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=0,
                               experiment_type="accumulation")
            _write_research_run(d, manifest=m, metrics_rows=[
                {"pending_capacity_rejections": "5"}])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "UNEXPECTED_CAPACITY_REJECTION")

    def test_saturation_not_reached(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=0,
                               experiment_type="saturation",
                               selector_mode="stateful")
            _write_research_run(d, manifest=m)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SATURATION_NOT_REACHED")


class TestExperimentTypeValidation(unittest.TestCase):

    def test_unknown_experiment_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(experiment_type="nonexistent")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "UNSUPPORTED_EXPERIMENT_TYPE")

    def test_accumulation_valid(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d, manifest=_make_manifest(experiment_type="accumulation"))
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")

    def test_saturation_valid_when_saturated(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, experiment_type="saturation",
                               selector_mode="stateful", max_pending=100)
            _write_research_run(d, manifest=m, metrics_rows=[
                {"pending_current": "100", "pending_peak": "100",
                 "pending_capacity_rejections": "5"}])
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")

    def test_saturation_peak_below_max_pending_not_reached(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, experiment_type="saturation",
                               selector_mode="stateful", max_pending=100)
            _write_research_run(d, manifest=m, metrics_rows=[
                {"pending_current": "90", "pending_peak": "90",
                 "pending_capacity_rejections": "5"}])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "SATURATION_NOT_REACHED")

    def test_accumulation_no_saturation_check(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, experiment_type="accumulation",
                               selector_mode="stateful")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
                json.dump({"outcome": "completed_granted"}, f)
                f.write("\n")
            _write_metrics(d, rows=[
                {"pending_current": "0", "pending_peak": "0",
                 "pending_capacity_rejections": "0",
                 "start_list_len": "0", "end_list_len": "0"},
            ])
            result = validate_run(d)
            self.assertNotEqual(result["reason_code"], "SATURATION_NOT_REACHED")

    def test_missing_experiment_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["experiment_type"]
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "MISSING_REQUIRED_FIELD")
            fields = [detail["field"] for detail in result.get("details", [])
                      if isinstance(detail, dict) and "field" in detail]
            self.assertIn("experiment_type", fields)

    def test_null_experiment_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["experiment_type"] = None
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")

    def test_empty_string_experiment_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["experiment_type"] = ""
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")

    def test_non_string_experiment_type_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["experiment_type"] = 42
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VOID")

    def test_missing_experiment_type_no_accumulation_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["experiment_type"]
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertNotEqual(result["structured_status"], "RUN_VALID")

    def test_missing_experiment_type_does_not_reach_accumulation_checks(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["experiment_type"]
            m["configuration_id"] = compute_configuration_id(m)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertNotEqual(result.get("reason_code"), "UNEXPECTED_CAPACITY_REJECTION")
            self.assertNotEqual(result.get("reason_code"), "SATURATION_NOT_REACHED")


class TestResearchArtifacts(unittest.TestCase):
    """Research runs require every Gate B artifact (plan §25.1, §30.5, §32.6)."""

    def _m(self, **kw):
        return _make_manifest(legit_count=2, **kw)

    def test_complete_run_is_valid(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            r = validate_run(d)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)
            self.assertTrue(r["research_run"])

    def test_docker_stats_missing(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), write_docker=False)
            self.assertEqual(validate_run(d)["reason_code"], "DOCKER_STATS_MISSING")

    def test_docker_stats_empty(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), docker_rows=0)
            self.assertEqual(validate_run(d)["reason_code"], "DOCKER_STATS_EMPTY")

    def test_docker_stats_malformed_header(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            with open(os.path.join(d, "docker-stats.csv"), "w") as f:
                f.write("")
            self.assertEqual(validate_run(d)["reason_code"], "DOCKER_STATS_MALFORMED")

    def test_docker_stats_malformed_row(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            with open(os.path.join(d, "docker-stats.csv"), "w") as f:
                f.write("sample_index,monotonic_ns,cpu_percent\n1,2\n")
            self.assertEqual(validate_run(d)["reason_code"], "DOCKER_STATS_MALFORMED")

    def test_monitor_marker_is_not_monitoring_data(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), write_docker=False)
            with open(os.path.join(d, "monitor_marker.json"), "w") as f:
                json.dump({"available": False, "reason_code": "MONITOR_TARGET_MISSING",
                           "is_monitoring_data": False}, f)
            self.assertEqual(validate_run(d)["reason_code"], "DOCKER_STATS_MISSING")

    def test_stream_files_missing(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), write_streams=False)
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_RECORDS_MISSING")
            self.assertEqual(r["details"][0]["artifact"], "stream_start_csv")

    def test_stream_end_missing(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            os.remove(os.path.join(d, "connections_end_sorted.csv"))
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_RECORDS_MISSING")
            self.assertEqual(r["details"][0]["artifact"], "stream_end_csv")

    def test_stream_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            with open(os.path.join(d, "connections_start.csv"), "w") as f:
                f.write("a,b\n1,2\n")
            self.assertEqual(validate_run(d)["reason_code"], "LIFECYCLE_RECORDS_MALFORMED")

    def test_termination_evidence_missing(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), write_run_status=False)
            self.assertEqual(validate_run(d)["reason_code"], "TERMINATION_EVIDENCE_MISSING")

    def test_forced_kill_not_graceful(self):
        with tempfile.TemporaryDirectory() as d:
            term = dict(GRACEFUL_TERMINATION, sigkill_used=True, graceful=False,
                        server_exit_code=-9)
            _write_research_run(d, manifest=self._m(), termination=term)
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "TERMINATION_NOT_GRACEFUL")
            self.assertTrue(r["details"][0]["sigkill_used"])

    def test_unknown_graceful_is_not_success(self):
        with tempfile.TemporaryDirectory() as d:
            term = dict(GRACEFUL_TERMINATION, graceful="unknown")
            _write_research_run(d, manifest=self._m(), termination=term)
            self.assertEqual(validate_run(d)["reason_code"], "TERMINATION_NOT_GRACEFUL")

    def test_missing_final_snapshot_void(self):
        with tempfile.TemporaryDirectory() as d:
            term = dict(GRACEFUL_TERMINATION, final_snapshot_evidence=False)
            _write_research_run(d, manifest=self._m(), termination=term)
            self.assertEqual(validate_run(d)["reason_code"], "FINAL_SNAPSHOT_MISSING")

    def test_unknown_final_snapshot_void(self):
        with tempfile.TemporaryDirectory() as d:
            term = dict(GRACEFUL_TERMINATION, final_snapshot_evidence="unknown")
            _write_research_run(d, manifest=self._m(), termination=term)
            self.assertEqual(validate_run(d)["reason_code"], "FINAL_SNAPSHOT_MISSING")

    def test_count_mismatch_start_rows(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m())
            with open(os.path.join(d, "connections_start.csv"), "a") as f:
                f.write("2,99,9.0,127.0.0.1,pending\n")
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_COUNT_MISMATCH")

    def test_count_mismatch_probe_reconciliation(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), probes=1,
                                readiness={"readiness_probe_successes": 2})
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_COUNT_MISMATCH")
            self.assertEqual(r["details"][0]["readiness_probe_successes"], 2)

    def test_readiness_probe_explains_extra_connection(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), probes=3)
            r = validate_run(d)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)
            recon = [x for x in r["details"] if isinstance(x, dict)
                     and x.get("check") == "count_reconciliation"][0]
            self.assertEqual(recon["eof_before_frame_rows"], 3)
            self.assertEqual(recon["expected_physical_connections"],
                             recon["physical_connections"])

    def test_phase_b_connections_counted(self):
        with tempfile.TemporaryDirectory() as d:
            legit = [{"outcome": "completed_redeemed", "phase_b_open_ts": 1.0},
                     {"outcome": "completed_granted", "phase_b_open_ts": None}]
            _write_research_run(d, manifest=self._m(), legit_records=legit)
            r = validate_run(d)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)
            recon = [x for x in r["details"] if isinstance(x, dict)
                     and x.get("check") == "count_reconciliation"][0]
            self.assertEqual(recon["physical_connections"], 1 + 3)

    def test_attacker_phase_b_nonzero_void(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=2)
            attack = [{"outcome": "abandoned", "phase_b_open_ts": None},
                      {"outcome": "completed_redeemed", "phase_b_open_ts": 5.0}]
            _write_research_run(d, manifest=m, attack_records=attack,
                                metrics_rows=[{"pending_current": "1", "pending_peak": "1"}])
            self.assertEqual(validate_run(d)["reason_code"], "ATTACKER_PHASE_B_NONZERO")

    def test_expiry_observed_void(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(),
                                metrics_rows=[{"pending_expired": "1"}])
            self.assertEqual(validate_run(d)["reason_code"], "EXPIRY_OBSERVED")
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(selector_mode="stateless"),
                                metrics_rows=[{"stale_token": "2"}])
            self.assertEqual(validate_run(d)["reason_code"], "EXPIRY_OBSERVED")

    def test_stateless_pending_nonzero_void(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(selector_mode="stateless"),
                                metrics_rows=[{"pending_current": "1", "pending_peak": "1"}])
            self.assertEqual(validate_run(d)["reason_code"], "STATELESS_PENDING_NONZERO")

    def test_accumulation_not_observed_void(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=2)
            _write_research_run(d, manifest=m)
            self.assertEqual(validate_run(d)["reason_code"], "ACCUMULATION_NOT_OBSERVED")

    def test_accumulation_observed_valid(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, attack_count=2)
            _write_research_run(d, manifest=m,
                                metrics_rows=[{"pending_current": "2", "pending_peak": "2"}])
            r = validate_run(d)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)

    def test_non_research_fixture_skips_artifact_checks(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=self._m(), write_docker=False,
                                write_streams=False, write_run_status=False)
            r = validate_run(d, expectations={"research_run": False})
            self.assertEqual(r["structured_status"], "RUN_VALID")
            self.assertFalse(r["research_run"])
            self.assertIn({"check": "research_artifacts", "status": "not_applicable",
                           "research_run": False}, r["details"])


class TestArtifactPathResolution(unittest.TestCase):

    def test_recorded_paths_resolve_to_run_dir(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=2)
            m["artifact_paths"] = {
                "stream_start_csv": "/elsewhere/original/connections_start.csv",
                "stream_end_csv": "/elsewhere/original/connections_end_sorted.csv",
                "server_metrics_csv": "/elsewhere/original/server_metrics.csv",
                "docker_stats_csv": "/elsewhere/original/docker-stats.csv",
            }
            _write_research_run(d, manifest=m)
            r = validate_run(d)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)

    def test_recorded_path_pointing_at_different_file_is_void(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as other:
            m = _make_manifest(legit_count=2)
            other_metrics = os.path.join(other, "server_metrics.csv")
            with open(other_metrics, "w") as f:
                f.write("different,content\n1,2\n")
            m["artifact_paths"] = {"server_metrics_csv": other_metrics}
            _write_research_run(d, manifest=m)
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_PATH_MISMATCH")

    def test_missing_lifecycle_file_is_not_replaced_by_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=2)
            m["artifact_paths"] = {"stream_start_csv": os.path.join(d, "custom_start.csv")}
            _write_research_run(d, manifest=m)
            # default-named file exists, but the recorded name does not
            r = validate_run(d)
            self.assertEqual(r["reason_code"], "LIFECYCLE_RECORDS_MISSING")


class TestIndependentExpectations(unittest.TestCase):

    def test_experiment_type_expectation_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1))
            r = validate_run(d, expectations={"experiment_type": "saturation"})
            self.assertEqual(r["reason_code"], "EXPERIMENT_TYPE_MISMATCH")

    def test_count_expectation_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1))
            r = validate_run(d, expectations={"legit_count": 7})
            self.assertEqual(r["reason_code"], "LEGIT_COUNT_MISMATCH")
            r = validate_run(d, expectations={"attack_count": 7})
            self.assertEqual(r["reason_code"], "ATTACK_COUNT_MISMATCH")


class TestRevisionLookupUsesRepoRoot(unittest.TestCase):

    def test_revision_verified_against_manifest_repo_root(self):
        import subprocess
        head = subprocess.run(["git", "-C", PROJECT_ROOT, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(legit_count=1, repo_revision=head)
            m["repo_root"] = PROJECT_ROOT
            _write_research_run(d, manifest=m)
            cwd = os.getcwd()
            os.chdir(d)
            try:
                r = validate_run(d)
            finally:
                os.chdir(cwd)
            self.assertEqual(r["structured_status"], "RUN_VALID", r)
            self.assertTrue(any(isinstance(x, str) and "is a local commit" in x
                                for x in r["details"]), r["details"])


class TestCliNonResearchFlag(unittest.TestCase):

    def test_cli_non_research_flag(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            _write_research_run(d, manifest=_make_manifest(legit_count=1),
                                write_docker=False, write_streams=False,
                                write_run_status=False)
            script = os.path.join(PROJECT_ROOT, "scripts", "split", "validate_split_run.py")
            r = subprocess.run([sys.executable, script, d], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(json.loads(r.stdout)["reason_code"], "LIFECYCLE_RECORDS_MISSING")
            r = subprocess.run([sys.executable, script, d, "--non-research"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0)
            self.assertFalse(json.loads(r.stdout)["research_run"])


class TestRevisionReasonCode(unittest.TestCase):

    def test_short_revision_is_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="abc123")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MALFORMED")

    def test_non_hex_40_char_revision_is_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="g" * 40)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MALFORMED")

    def test_41_char_hex_revision_is_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="a" * 41)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MALFORMED")

    def test_valid_but_unavailable_revision_not_malformed(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="d" * 40)
            _write_valid_run(d, manifest=m)
            result = validate_run(d)
            self.assertNotEqual(result.get("reason_code"), "REPOSITORY_REVISION_MALFORMED")

    def test_empty_revision_is_missing(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(repo_revision="")
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "REPOSITORY_REVISION_MISSING")


class TestReasonPrecedence(unittest.TestCase):

    def test_manifest_missing_before_parameter_check(self):
        with tempfile.TemporaryDirectory() as d:
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MANIFEST_MISSING")

    def test_schema_version_before_field_check(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            m["schema_version"] = 999
            del m["selector_mode"]
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "UNSUPPORTED_SCHEMA_VERSION")

    def test_missing_field_before_parameter_check(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest()
            del m["repo_revision"]
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "MISSING_REQUIRED_FIELD")

    def test_parameter_sha_before_metrics(self):
        with tempfile.TemporaryDirectory() as d:
            m = _make_manifest(params_sha256="c" * 64)
            with open(os.path.join(d, "manifest.json"), "w") as f:
                json.dump(m, f)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "PARAMETER_SHA256_MISMATCH")


class TestHandleDigestCorrelation(unittest.TestCase):
    """Plan §29.4 / §44.22 / Gate B item 6: client and server handle_digest
    values must correlate through the durable server log."""

    D1 = "0123456789abcdef"
    D2 = "fedcba9876543210"

    def _records(self):
        legit = [
            {"outcome": "completed_granted", "issue_ts_wall": 0.0,
             "phase_b_open_ts": None, "handle_digest": None},
            {"outcome": "completed_redeemed", "issue_ts_wall": 1.0,
             "phase_b_open_ts": 2.0, "handle_digest": self.D1},
        ]
        attack = [{"outcome": "abandoned", "phase_b_open_ts": None,
                   "handle_digest": self.D2}]
        return legit, attack

    def _write(self, d, log_lines):
        legit, attack = self._records()
        m = _make_manifest(legit_count=2, attack_count=1)
        _write_research_run(d, manifest=m, legit_records=legit,
                            attack_records=attack,
                            metrics_rows=[dict(pending_current="1", pending_peak="1")])
        if log_lines is not None:
            os.makedirs(os.path.join(d, "server_logs"), exist_ok=True)
            with open(os.path.join(d, "server_logs", "dos_detection.log"), "w") as f:
                f.write("2026-08-23 00:00:00,000 - INFO - Attack logging configured.\n")
                for line in log_lines:
                    f.write(f"2026-08-23 00:00:01,000 - INFO - {line}\n")

    def _check(self, result):
        return [x for x in result["details"] if isinstance(x, dict)
                and x.get("check") == "handle_digest_correlation"][0]

    def test_correlated_log_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, [
                f"Phase A issued: handle_digest={self.D1} T=100 ip=127.0.0.1 escalation=1",
                f"Phase A issued: handle_digest={self.D2} T=100 ip=127.0.0.1 escalation=2",
                f"Phase B verdict: handle_digest={self.D1} result=valid ip=127.0.0.1",
            ])
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID", result)
            chk = self._check(result)
            self.assertEqual(chk["status"], "passed")
            self.assertEqual(chk["client_unique_digests"], 2)
            self.assertEqual(chk["server_phase_a_unique_digests"], 2)
            self.assertEqual(chk["server_phase_b_events"], 1)

    def test_server_log_absent_is_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, None)
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "HANDLE_DIGEST_CORRELATION_MISSING")

    def test_client_digest_absent_from_server_is_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, [
                f"Phase A issued: handle_digest={self.D1} T=100 ip=127.0.0.1 escalation=1",
            ])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "HANDLE_DIGEST_CORRELATION_MISSING")
            self.assertIn(self.D2, result["details"][0]["missing_on_server"])

    def test_phase_b_without_phase_a_is_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, [
                f"Phase A issued: handle_digest={self.D1} T=100 ip=127.0.0.1 escalation=1",
                f"Phase A issued: handle_digest={self.D2} T=100 ip=127.0.0.1 escalation=2",
                "Phase B reject: handle_digest=aaaaaaaaaaaaaaaa result=unknown_handle ip=127.0.0.1",
            ])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "HANDLE_DIGEST_CORRELATION_MISMATCH")

    def test_malformed_server_digest_is_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            self._write(d, [
                f"Phase A issued: handle_digest={self.D1} T=100 ip=127.0.0.1 escalation=1",
                f"Phase A issued: handle_digest={self.D2} T=100 ip=127.0.0.1 escalation=2",
                "Phase A issued: handle_digest=NOTHEX T=100 ip=127.0.0.1 escalation=3",
            ])
            result = validate_run(d)
            self.assertEqual(result["reason_code"], "HANDLE_DIGEST_CORRELATION_MISMATCH")

    def test_no_client_digests_is_not_applicable(self):
        with tempfile.TemporaryDirectory() as d:
            _write_valid_run(d)
            result = validate_run(d)
            self.assertEqual(result["structured_status"], "RUN_VALID")
            self.assertEqual(self._check(result)["status"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
