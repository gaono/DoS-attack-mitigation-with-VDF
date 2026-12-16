"""Tests for src/dos/metrics_sampler.py (CP2)."""

import csv
import os
import tempfile
import time
import unittest

from src.dos.metrics_sampler import MetricsSampler, FIELD_NAMES, SCHEMA_VERSION


class TestMetricsSampler(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="metrics_test_")
        self._csv_path = os.path.join(self._tmpdir, "test_metrics.csv")

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _make_snapshot_fn(self, pending_current=0, pending_peak=0):
        def fn():
            return {
                "pending_current": pending_current,
                "pending_peak": pending_peak,
                "pending_currently_verifying": 0,
                "pending_expired": 0,
                "pending_consumed": 0,
                "pending_capacity_rejections": 0,
                "pending_invalid_redemptions": 0,
                "pending_binding_rejections": 0,
                "pending_unknown_handle": 0,
                "pending_concurrent_rejections": 0,
                "pending_stuck_recoveries": 0,
                "replay_current": 0,
                "replay_peak": 0,
                "replay_rejections": 0,
                "invalid_token_auth": 0,
                "stale_token": 0,
                "future_token": 0,
                "policy_mismatch": 0,
                "binding_mismatch": 0,
                "handle_token_mismatch": 0,
                "phase_b_handle_token_mismatch": 0,
                "physical_connections": 5,
                "completed_connections": 5,
                "phase_a_attempts": 3,
                "phase_a_challenge_required": 2,
                "phase_a_challenge_issued": 2,
                "phase_a_unchallenged_grants": 1,
                "phase_a_capacity_rejections": 0,
                "phase_a_issue_send_failures": 0,
                "phase_a_issue_ambiguous_delivery": 0,
                "phase_b_attempts": 1,
                "phase_b_successes": 1,
                "phase_b_failures": 0,
                "active_handlers": 0,
                "start_list_len": 5,
                "end_list_len": 5,
                "rate_limiter_sources": 1,
                "escalation_sources": 1,
            }
        return fn

    def test_creates_csv_with_header(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        sampler.stop(final_snapshot=False)
        with open(self._csv_path, "r") as f:
            reader = csv.reader(f)
            header = next(reader)
        self.assertEqual(header, FIELD_NAMES)

    def test_final_snapshot_writes_one_row(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(pending_current=42),
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        with open(self._csv_path, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(int(rows[0]["pending_current"]), 42)
        self.assertEqual(int(rows[0]["schema_version"]), SCHEMA_VERSION)
        self.assertGreater(float(rows[0]["ts_monotonic"]), 0)
        self.assertGreater(float(rows[0]["ts_wall"]), 0)
        self.assertIn("run_id", rows[0])

    def test_stop_without_final_snapshot_keeps_file_for_caller(self):
        """Server._cleanup stops periodic sampling first, drains handlers,
        and only then writes the final snapshot itself. stop(final_snapshot=
        False) must therefore leave the file open; the caller-written final
        row must land; close() must then be idempotent."""
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(pending_current=7),
        )
        sampler.start()
        sampler.stop(final_snapshot=False)
        self.assertIsNotNone(sampler._file)
        sampler._write_one_sample(is_final=True)
        self.assertEqual(sampler.rows_written, 1)
        self.assertFalse(sampler.failure_state["final_snapshot_failed"])
        sampler.close()
        sampler.close()
        self.assertIsNone(sampler._file)
        with open(self._csv_path, "r") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["pending_current"], "7")

    def test_stop_with_final_snapshot_closes_file(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        self.assertIsNone(sampler._file)
        self.assertEqual(sampler.rows_written, 1)

    def test_interval_sampling(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=0.1,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        time.sleep(0.5)
        sampler.stop(final_snapshot=True)
        with open(self._csv_path, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        self.assertGreaterEqual(len(rows), 3)

    def test_rows_written_counter(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        self.assertEqual(sampler.rows_written, 0)
        sampler.stop(final_snapshot=True)
        self.assertEqual(sampler.rows_written, 1)

    def test_no_snapshot_fn_does_not_crash(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=None,
        )
        sampler.start()
        sampler.stop(final_snapshot=True)

    def test_all_field_names_present(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        with open(self._csv_path, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        self.assertEqual(len(rows), 1)
        for field in FIELD_NAMES:
            self.assertIn(field, rows[0], f"Missing field: {field}")

    def test_schema_version_field(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=self._make_snapshot_fn(),
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        with open(self._csv_path, "r") as f:
            reader = csv.DictReader(f)
            row = next(reader)
        self.assertEqual(int(row["schema_version"]), SCHEMA_VERSION)


class TestMetricsSamplerPrivacy(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="metrics_priv_")
        self._csv_path = os.path.join(self._tmpdir, "test_metrics.csv")

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_no_handles_or_tokens_in_output(self):
        """Metrics CSV must not contain full handles, tokens, or proofs."""
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=lambda: {
                "pending_current": 1,
                "pending_peak": 1,
            },
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        with open(self._csv_path, "r") as f:
            content = f.read()
        for field_name in FIELD_NAMES:
            self.assertNotIn("token_urlsafe", content)
            self.assertNotIn("BEGIN PROOF", content)


if __name__ == "__main__":
    unittest.main()
