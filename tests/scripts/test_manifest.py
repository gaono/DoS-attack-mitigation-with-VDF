"""Tests for experiment manifest generation and configuration identity.

Covers: parameter fingerprinting, configuration_id computation,
manifest generation, and schema validation.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.manifest import (
    CONFIGURATION_ID_FIELDS,
    REQUIRED_MANIFEST_FIELDS,
    SCHEMA_VERSION,
    compute_configuration_id,
    fingerprint_params,
    generate_manifest,
    get_repo_revision,
    validate_manifest_schema,
)

CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
EXPECTED_PARAMS_SHA256 = (
    "96666d5cd0a23e9d5a84d8342c70737d215968680a0d1c0e4c16c2063d3694e7"
)


def _base_config(**overrides):
    c = {
        "selector_mode": "stateful",
        "protocol_mode": "split",
        "run_id": "test_001",
        "experiment_type": "accumulation",
        "fixed_t": 1000,
        "base_t": 1000,
        "max_pending": 10000,
        "pending_ttl": 900,
        "growth_model": "constant",
        "max_conn": 5,
        "window": 60,
        "hold_time": 0,
        "metrics_interval": 5,
        "legit_count": 100,
        "legit_interval": 3,
        "legit_jitter": 0.1,
        "attack_count": 500,
        "attack_interval": 0.5,
        "attack_jitter": 0.1,
        "warmup_secs": 30,
        "grace_secs": 10,
        "seed": 42,
        "record_lists": "off",
        "params_file": CANONICAL_PARAMS,
    }
    c.update(overrides)
    return c


def _write_temp_params(tmpdir, n=None, g=2, t=1000):
    """Write a temporary parameter file. Returns the path."""
    if n is None:
        n = 2 ** 127 - 1
    path = os.path.join(tmpdir, "vdf_params.txt")
    with open(path, "w") as f:
        f.write(f"{n}\n{g}\n{t}\n")
    return path


class TestParameterFingerprint(unittest.TestCase):

    def test_canonical_params_sha256(self):
        fp = fingerprint_params(CANONICAL_PARAMS)
        self.assertEqual(fp["sha256"], EXPECTED_PARAMS_SHA256)

    def test_canonical_modulus_bits(self):
        fp = fingerprint_params(CANONICAL_PARAMS)
        self.assertEqual(fp["modulus_bits"], 2048)

    def test_canonical_decimal_digits(self):
        fp = fingerprint_params(CANONICAL_PARAMS)
        self.assertEqual(fp["decimal_digits"], 617)

    def test_sha256_is_64_lowercase_hex(self):
        fp = fingerprint_params(CANONICAL_PARAMS)
        self.assertEqual(len(fp["sha256"]), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in fp["sha256"]))

    def test_follows_supplied_path(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = _write_temp_params(tmpdir)
            fp = fingerprint_params(path)
            self.assertNotEqual(fp["sha256"], EXPECTED_PARAMS_SHA256)
            self.assertEqual(fp["modulus_bits"], 127)
            self.assertEqual(fp["decimal_digits"], len(str(2 ** 127 - 1)))

    def test_alternate_file_fingerprinted_not_default(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            n = 2 ** 255 - 19
            path = _write_temp_params(tmpdir, n=n)
            fp = fingerprint_params(path)
            self.assertEqual(fp["modulus_bits"], n.bit_length())
            self.assertEqual(fp["decimal_digits"], len(str(n)))
            self.assertNotEqual(fp["sha256"], EXPECTED_PARAMS_SHA256)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            fingerprint_params("/nonexistent/path/vdf_params.txt")

    def test_malformed_file_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "bad.txt")
            with open(path, "w") as f:
                f.write("not_a_number\n2\n")
            with self.assertRaises(ValueError):
                fingerprint_params(path)

    def test_single_line_file_raises(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "short.txt")
            with open(path, "w") as f:
                f.write("12345\n")
            with self.assertRaises(ValueError):
                fingerprint_params(path)


class TestConfigurationId(unittest.TestCase):

    def _manifest(self, **overrides):
        m = {
            "fixed_t": 1000, "base_t": 1000, "growth_model": "constant",
            "max_conn": 5, "window": 60, "hold_time": 0,
            "pending_ttl": 900, "max_pending": 10000,
            "legit_count": 100, "legit_interval": 3, "legit_jitter": 0.1,
            "attack_count": 500, "attack_interval": 0.5, "attack_jitter": 0.1,
            "warmup_secs": 30, "grace_secs": 10, "seed": 42,
            "protocol_mode": "split", "params_sha256": "a" * 64,
            "metrics_interval": 5, "record_lists": "off",
            "selector_mode": "stateful", "condition_id": "C3",
            "repetition_id": "rep1", "run_id": "run_001",
            "timestamp_utc": "2026-08-20T00:00:00Z",
            "experiment_type": "accumulation",
            "repo_revision": "a" * 40,
            "params_file": "/some/path",
            "params_modulus_bits": 2048,
            "params_decimal_digits": 617,
        }
        m.update(overrides)
        return m

    def test_deterministic(self):
        m = self._manifest()
        self.assertEqual(compute_configuration_id(m), compute_configuration_id(m))

    def test_separate_processes_same_result(self):
        m = self._manifest()
        cid = compute_configuration_id(m)
        code = textwrap.dedent(f"""\
            import json, sys, os
            sys.path.insert(0, {PROJECT_ROOT!r})
            from scripts.split.manifest import compute_configuration_id
            m = json.loads(sys.stdin.read())
            print(compute_configuration_id(m))
        """)
        result = subprocess.run(
            [sys.executable, "-c", code],
            input=json.dumps(m), capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.stdout.strip(), cid)

    def test_dictionary_order_irrelevant(self):
        m1 = self._manifest()
        m2 = dict(reversed(list(m1.items())))
        self.assertEqual(compute_configuration_id(m1), compute_configuration_id(m2))

    def test_stateful_stateless_equal(self):
        sf = self._manifest(selector_mode="stateful")
        sl = self._manifest(selector_mode="stateless")
        self.assertEqual(compute_configuration_id(sf), compute_configuration_id(sl))

    def test_condition_id_excluded(self):
        c1 = self._manifest(condition_id="C1")
        c2 = self._manifest(condition_id="C2")
        self.assertEqual(compute_configuration_id(c1), compute_configuration_id(c2))

    def test_repetition_id_excluded(self):
        r1 = self._manifest(repetition_id="rep1")
        r2 = self._manifest(repetition_id="rep2")
        self.assertEqual(compute_configuration_id(r1), compute_configuration_id(r2))

    def test_run_id_excluded(self):
        a = self._manifest(run_id="aaa")
        b = self._manifest(run_id="bbb")
        self.assertEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_timestamp_excluded(self):
        a = self._manifest(timestamp_utc="2026-01-01T00:00:00Z")
        b = self._manifest(timestamp_utc="2026-12-31T23:59:59Z")
        self.assertEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_experiment_type_included(self):
        a = self._manifest(experiment_type="accumulation")
        b = self._manifest(experiment_type="saturation")
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_same_experiment_type_same_id(self):
        a = self._manifest(experiment_type="accumulation")
        b = self._manifest(experiment_type="accumulation")
        self.assertEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_repo_revision_excluded(self):
        a = self._manifest(repo_revision="a" * 40)
        b = self._manifest(repo_revision="b" * 40)
        self.assertEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_artifact_paths_excluded(self):
        a = self._manifest(params_file="/path/a")
        b = self._manifest(params_file="/path/b")
        self.assertEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_changing_fixed_t_changes_id(self):
        a = self._manifest(fixed_t=1000)
        b = self._manifest(fixed_t=2000)
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_changing_growth_model_changes_id(self):
        a = self._manifest(growth_model="constant")
        b = self._manifest(growth_model="linear")
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_changing_max_pending_changes_id(self):
        a = self._manifest(max_pending=100)
        b = self._manifest(max_pending=10000)
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_changing_seed_changes_id(self):
        a = self._manifest(seed=1)
        b = self._manifest(seed=2)
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_changing_params_sha256_changes_id(self):
        a = self._manifest(params_sha256="a" * 64)
        b = self._manifest(params_sha256="b" * 64)
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_each_controlled_field_changes_id(self):
        base = self._manifest()
        base_id = compute_configuration_id(base)
        for field in CONFIGURATION_ID_FIELDS:
            m = self._manifest()
            if field == "client_config":
                continue  # optional; covered by test_client_config_changes_id
            original = m[field]
            if isinstance(original, str):
                m[field] = original + "_changed"
            elif isinstance(original, (int, float)):
                m[field] = original + 999
            alt_id = compute_configuration_id(m)
            self.assertNotEqual(
                base_id, alt_id,
                f"Changing {field} did not change configuration_id",
            )

    def test_client_config_changes_id(self):
        # absent for the historical default client path, so default IDs are unchanged
        base_id = compute_configuration_id(self._manifest())
        cc = {"client_impl": "unified", "solve_timeout": 180.0,
              "attacker_strategy": "abandon", "attacker_mode": "inter",
              "attacker_processes": 1, "attacker_solver_workers": 1}
        with_cc = compute_configuration_id(self._manifest(client_config=cc))
        self.assertNotEqual(base_id, with_cc)
        changed = compute_configuration_id(
            self._manifest(client_config=dict(cc, attacker_processes=2)))
        self.assertNotEqual(with_cc, changed)
        # the arm is not a controlled field: VDF and PoW runs pair by configuration_id
        self.assertEqual(base_id, compute_configuration_id(self._manifest(arm="hashcash")))

    def test_output_is_64_lowercase_hex(self):
        cid = compute_configuration_id(self._manifest())
        self.assertEqual(len(cid), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in cid))

    def test_delimiter_strings_no_collision(self):
        a = self._manifest(growth_model="constant,seed")
        b = self._manifest(growth_model="constant")
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))

    def test_distinct_json_types_remain_distinct(self):
        a = self._manifest(seed=42)
        b = self._manifest()
        b["seed"] = "42"
        self.assertNotEqual(compute_configuration_id(a), compute_configuration_id(b))


class TestManifestGeneration(unittest.TestCase):

    def test_roundtrip_json(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        serialized = json.dumps(manifest)
        loaded = json.loads(serialized)
        self.assertEqual(manifest, loaded)

    def test_required_fields_present(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        for field in REQUIRED_MANIFEST_FIELDS:
            self.assertIn(field, manifest, f"Missing required field: {field}")

    def test_field_types_stable(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        for field, expected_type in REQUIRED_MANIFEST_FIELDS.items():
            self.assertIsInstance(
                manifest[field], expected_type,
                f"Field {field} has wrong type",
            )

    def test_repo_revision_full_hash(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        rev = manifest["repo_revision"]
        self.assertEqual(len(rev), 40)
        self.assertTrue(all(c in "0123456789abcdef" for c in rev))

    def test_params_digest_full_hex(self):
        config = _base_config()
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(len(manifest["params_sha256"]), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in manifest["params_sha256"]))

    def test_params_modulus_bits_canonical(self):
        config = _base_config()
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(manifest["params_modulus_bits"], 2048)

    def test_params_decimal_digits_canonical(self):
        config = _base_config()
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(manifest["params_decimal_digits"], 617)

    def test_follows_supplied_params_path(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            n = 2 ** 127 - 1
            alt_path = _write_temp_params(tmpdir, n=n)
            config = _base_config(params_file=alt_path, repo_revision="a" * 40)
            manifest = generate_manifest(config, params_path=alt_path)
            self.assertNotEqual(manifest["params_sha256"], EXPECTED_PARAMS_SHA256)
            self.assertEqual(manifest["params_modulus_bits"], 127)
            self.assertEqual(manifest["params_file"], alt_path)

    def test_configuration_id_in_manifest(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertIn("configuration_id", manifest)
        self.assertEqual(len(manifest["configuration_id"]), 64)

    def test_actual_configured_values_recorded(self):
        config = _base_config(
            base_t=5000, seed=99, legit_count=50, repo_revision="a" * 40,
        )
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(manifest["base_t"], 5000)
        self.assertEqual(manifest["seed"], 99)
        self.assertEqual(manifest["legit_count"], 50)

    def test_calibration_reference_uses_committed_artifacts(self):
        config = _base_config(
            repo_revision="a" * 40,
            calibration_commit="af9fa449df1777b24f4af7816ee6329384b8f687",
            calibration_record_path="docs/calibration/vdf_timing_calibration.md",
            calibration_record_sha256=(
                "82c15c1219a8ba1f296ae6ed8dc7583e3bf40614f74c3797eee026b76da43c95"
            ),
            calibration_samples_path="docs/calibration/vdf_calibration_samples.csv",
            calibration_samples_sha256=(
                "9b20919aac083ae2284ce106901321439f419e314653c1f19d9856e1ed7bdb4c"
            ),
            calibration_measurement_mode="unloaded",
            calibration_concurrency_level=1,
        )
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(
            manifest["calibration_commit"],
            "af9fa449df1777b24f4af7816ee6329384b8f687",
        )
        self.assertEqual(
            manifest["calibration_samples_sha256"],
            "9b20919aac083ae2284ce106901321439f419e314653c1f19d9856e1ed7bdb4c",
        )
        self.assertEqual(manifest["calibration_measurement_mode"], "unloaded")
        self.assertEqual(manifest["calibration_concurrency_level"], 1)

    def test_schema_version(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        self.assertEqual(manifest["schema_version"], SCHEMA_VERSION)

    def test_experiment_type_always_emitted(self):
        for et in ("accumulation", "saturation"):
            config = _base_config(repo_revision="a" * 40, experiment_type=et)
            manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
            self.assertEqual(manifest["experiment_type"], et)
            issues = validate_manifest_schema(manifest)
            self.assertEqual(issues, [])

    def test_experiment_type_is_required_field(self):
        self.assertIn("experiment_type", REQUIRED_MANIFEST_FIELDS)


class TestManifestSchemaValidation(unittest.TestCase):

    def test_valid_manifest_no_issues(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        issues = validate_manifest_schema(manifest)
        self.assertEqual(issues, [])

    def test_missing_field_detected(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        del manifest["repo_revision"]
        issues = validate_manifest_schema(manifest)
        fields = [f for f, _ in issues]
        self.assertIn("repo_revision", fields)

    def test_wrong_type_detected(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        manifest["schema_version"] = "1"
        issues = validate_manifest_schema(manifest)
        fields = [f for f, _ in issues]
        self.assertIn("schema_version", fields)

    def test_bad_sha256_format_detected(self):
        config = _base_config(repo_revision="a" * 40)
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        manifest["params_sha256"] = "too_short"
        issues = validate_manifest_schema(manifest)
        fields = [f for f, _ in issues]
        self.assertIn("params_sha256", fields)

    def test_revision_format_not_checked_by_schema(self):
        config = _base_config()
        manifest = generate_manifest(config, params_path=CANONICAL_PARAMS)
        manifest["repo_revision"] = "short"
        issues = validate_manifest_schema(manifest)
        fields = [f for f, _ in issues]
        self.assertNotIn("repo_revision", fields)


class TestGetRepoRevision(unittest.TestCase):

    def test_returns_40_char_hex(self):
        rev = get_repo_revision()
        if rev is not None:
            self.assertEqual(len(rev), 40)
            self.assertTrue(all(c in "0123456789abcdef" for c in rev))


class TestCompareIntegration(unittest.TestCase):
    """Verify compare_split_runs.py delegates to the shared implementation."""

    def test_compare_uses_shared_implementation(self):
        from scripts.split.compare_split_runs import compute_configuration_id as compare_fn
        m = {
            "fixed_t": 1000, "base_t": 1000, "growth_model": "constant",
            "max_conn": 5, "window": 60, "hold_time": 0,
            "pending_ttl": 900, "max_pending": 10000,
            "legit_count": 100, "legit_interval": 3, "legit_jitter": 0.1,
            "attack_count": 500, "attack_interval": 0.5, "attack_jitter": 0.1,
            "warmup_secs": 30, "grace_secs": 10, "seed": 42,
            "protocol_mode": "split", "params_sha256": "a" * 64,
            "metrics_interval": 5, "record_lists": "off",
        }
        self.assertEqual(compare_fn(m), compute_configuration_id(m))


if __name__ == "__main__":
    unittest.main()
