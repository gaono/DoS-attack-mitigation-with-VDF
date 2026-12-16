# tests/vdf/test_vdf.py
import hashlib
import random
import shutil
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import os
import sys
import time

import pytest

# Add project root to sys.path to allow importing 'src'
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

# Attempt to import necessary modules from the user's files
try:
    from src.vdf import wesolowski_library as vdf_lib
except ImportError as e:
    print(f"Import Error: {e}. Ensure '{PROJECT_ROOT}' is correct and contains 'src/vdf/wesolowski_library.py'.")
    sys.exit(1) # Exit if library is essential

from Crypto.Util import number

# --- Test Configuration ---
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
VDF_GEN_SCRIPT = os.path.join(PROJECT_ROOT, "src", "vdf", "gen.py")
VDF_EVAL_SCRIPT = os.path.join(PROJECT_ROOT, "src", "vdf", "eval.py")
VDF_VRFY_SCRIPT = os.path.join(PROJECT_ROOT, "src", "vdf", "vrfy.py")

# Default names used by the scripts (for workflow tests)
DEFAULT_PARAMS_FILE = os.path.join(DATA_DIR, "vdf_params.txt")
DEFAULT_OUTPUT_FILE = os.path.join(DATA_DIR, "vdf_output.txt")


# Small VDF parameters for faster library testing
TEST_N_BITS = 64 # VERY SMALL - ONLY FOR TESTING SPEED
TEST_T = 50      # Small T for faster testing

# --- Helper Functions ---

def run_script(script_path, args=[], timeout=60, cwd=PROJECT_ROOT):
    """Runs a python script using subprocess and returns its output."""
    # Ensure the script path is absolute or relative to the correct CWD
    if not os.path.isabs(script_path):
        script_path = os.path.join(cwd, script_path)

    # Check if script exists before running
    if not os.path.exists(script_path):
        print(f"Error: Script not found at {script_path}")
        return None, "FileNotFoundError", 1

    command = [sys.executable, script_path] + args # Use sys.executable for consistency
    print(f"Running command: {' '.join(command)} in {cwd}")
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=timeout, cwd=cwd)
        return result.stdout, result.stderr, result.returncode
    except subprocess.CalledProcessError as e:
        print(f"Error running {script_path}: {e}")
        print(f"Stdout: {e.stdout}")
        print(f"Stderr: {e.stderr}")
        return e.stdout, e.stderr, e.returncode
    except subprocess.TimeoutExpired as e:
        print(f"Error: Script {script_path} timed out after {timeout} seconds.")
        stdout = e.stdout.decode('utf-8', errors='ignore') if e.stdout else ""
        stderr = e.stderr.decode('utf-8', errors='ignore') if e.stderr else ""
        print(f"Stdout: {stdout}")
        print(f"Stderr: {stderr}")
        return stdout, stderr, -1 # Indicate timeout
    except Exception as e:
        print(f"An unexpected error occurred running {script_path}: {e}")
        return None, str(e), 1

def cleanup_files(*filenames):
    """Removes specified files if they exist."""
    for filename in filenames:
        abs_filename = os.path.join(PROJECT_ROOT, filename) # Ensure path is correct
        if os.path.exists(abs_filename):
            try:
                os.remove(abs_filename)
                print(f"Cleaned up: {abs_filename}")
            except OSError as e:
                print(f"Error removing file {abs_filename}: {e}")

def ensure_dir_exists(directory):
    """Creates a directory if it doesn't exist."""
    abs_dir = os.path.join(PROJECT_ROOT, directory)
    try:
        os.makedirs(abs_dir, exist_ok=True)
        # print(f"Ensured directory exists: {abs_dir}")
    except OSError as e:
        print(f"Error creating directory {abs_dir}: {e}")
        raise # Re-raise error if directory creation fails

def generate_test_vdf_params(filename, n_bits, time_param):
    """Generates small VDF parameters for testing purposes into the data dir."""
    print(f"\nGenerating temporary VDF parameters for testing (N={n_bits} bits, T={time_param})...")
    ensure_dir_exists(os.path.dirname(filename)) # Ensure data dir exists
    try:
        prime_len = n_bits // 2
        N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        g = 2 # Use fixed g=2 as in the library
        T = time_param
        with open(filename, "w") as f:
            f.write(f"{N}\n")
            f.write(f"{g}\n")
            f.write(f"{T}\n")
        print(f"Saved test parameters to {filename}")
        return N, g, T
    except Exception as e:
        print(f"Error generating test VDF parameters: {e}")
        return None, None, None

# --- Test Classes ---

class TestVDFWorkflow(unittest.TestCase):
    """Tests the execution flow of src/vdf/gen.py, eval.py, vrfy.py scripts
    using an isolated temporary workspace (never touches data/vdf_params.txt)."""

    _tmpdir = None

    @classmethod
    def setUpClass(cls):
        print("\nSetting up VDF Workflow Tests (isolated tmpdir)...")
        cls._tmpdir = tempfile.mkdtemp(prefix="vdf_workflow_test_")
        cls._params_file = os.path.join(cls._tmpdir, "vdf_params.txt")
        cls._output_file = os.path.join(cls._tmpdir, "vdf_output.txt")

    @classmethod
    def tearDownClass(cls):
        print("\nTearing down VDF Workflow Tests...")
        if cls._tmpdir and os.path.isdir(cls._tmpdir):
            shutil.rmtree(cls._tmpdir, ignore_errors=True)

    @unittest.skipIf(not os.path.exists(VDF_GEN_SCRIPT), f"{VDF_GEN_SCRIPT} not found")
    def test_01_vdf_gen_creates_file(self):
        """Test if gen.py runs and creates a parameter file at --output."""
        print("\nRunning test_01_vdf_gen_creates_file...")
        stdout, stderr, returncode = run_script(
            VDF_GEN_SCRIPT,
            args=["--bits", "64", "--output", self._params_file],
            timeout=60)
        self.assertEqual(returncode, 0, f"gen.py failed with stderr: {stderr}")
        self.assertTrue(os.path.exists(self._params_file),
                        f"{self._params_file} was not created by gen.py")
        with open(self._params_file, "r") as f:
            lines = f.readlines()
        self.assertEqual(len(lines), 3,
                         f"{self._params_file} does not contain 3 lines")
        try:
            _ = int(lines[0].strip())
            _ = int(lines[1].strip())
            _ = int(lines[2].strip())
        except ValueError:
            self.fail(f"{self._params_file} does not contain integers")

    @unittest.skipIf(not os.path.exists(VDF_EVAL_SCRIPT), f"{VDF_EVAL_SCRIPT} not found")
    def test_02_vdf_eval_creates_file(self):
        """Test if eval.py runs and creates an output file (requires params)."""
        print("\nRunning test_02_vdf_eval_creates_file...")
        if not os.path.exists(self._params_file):
            self.skipTest("Skipping eval test — params file does not exist (gen test failed?).")
        print("Running eval.py...")
        stdout, stderr, returncode = run_script(
            VDF_EVAL_SCRIPT,
            args=["--params-file", self._params_file,
                  "--output-file", self._output_file],
            timeout=300)
        self.assertEqual(returncode, 0, f"eval.py failed with stderr: {stderr}")
        self.assertTrue(os.path.exists(self._output_file),
                        f"{self._output_file} was not created by eval.py")
        with open(self._output_file, "r") as f:
            lines = f.readlines()
        self.assertEqual(len(lines), 2,
                         f"{self._output_file} does not contain 2 lines")
        try:
            _ = int(lines[0].strip())
            _ = int(lines[1].strip())
        except ValueError:
            self.fail(f"{self._output_file} does not contain integers")

    @unittest.skipIf(not os.path.exists(VDF_VRFY_SCRIPT), f"{VDF_VRFY_SCRIPT} not found")
    def test_03_vdf_vrfy_runs_successfully(self):
        """Test if vrfy.py runs and reports VALID (requires params & output)."""
        print("\nRunning test_03_vdf_vrfy_runs_successfully...")
        if not os.path.exists(self._params_file) or not os.path.exists(self._output_file):
            self.skipTest("Skipping verify test — params or output file does not exist.")
        stdout, stderr, returncode = run_script(
            VDF_VRFY_SCRIPT,
            args=["--params-file", self._params_file,
                  "--output-file", self._output_file],
            timeout=60)
        self.assertEqual(returncode, 0, f"vrfy.py failed with stderr: {stderr}")
        self.assertIn("Final Verification Result: VALID", stdout, "vrfy.py did not report VALID")


@pytest.fixture(scope="module", autouse=True)
def _module_tmp(tmp_path_factory):
    """A pytest-managed directory for the library tests' parameter file (F-16: never
    data/); module scope, so it exists before setUpClass runs."""
    TestVDFLibrary._tmp = str(tmp_path_factory.mktemp("vdf_library"))


class TestVDFLibrary(unittest.TestCase):
    """Tests the core functions of src.vdf.wesolowski_library directly."""

    @classmethod
    def setUpClass(cls):
        """Generate small VDF parameters for fast library testing."""
        print("\nSetting up VDF Library Tests...")
        cls._params_file = os.path.join(cls._tmp, "test_vdf_params.txt")
        cls.N, cls.g, cls.T = generate_test_vdf_params(cls._params_file, TEST_N_BITS, TEST_T)
        if not all([cls.N, cls.g, cls.T]):
            pytest.fail("Failed to generate VDF parameters for library tests.")
        print(f"\nPre-calculating VDF output y and proof pi for N={cls.N}, g={cls.g}, T={cls.T}...")
        start_time = time.time()
        cls.y = vdf_lib.evaluate_vdf(cls.N, cls.g, cls.T)
        cls.pi, cls.l = vdf_lib.generate_wesolowski_proof(cls.N, cls.g, cls.T, cls.y)
        print(f"Pre-calculation complete ({time.time() - start_time:.2f}s).")


    @classmethod
    def tearDownClass(cls):
        print("\nTearing down VDF Library Tests...")
        cleanup_files(cls._params_file)

    def test_vdf_evaluation_and_proof_types(self):
        """Test the types and basic properties of VDF evaluation and proof."""
        print("\nRunning test_vdf_evaluation_and_proof_types...")
        self.assertIsInstance(self.y, int); self.assertIsInstance(self.pi, int); self.assertIsInstance(self.l, int)
        self.assertGreater(self.y, 0); self.assertGreater(self.pi, 0)
        self.assertTrue(self.l % 2 != 0, f"Challenge l ({self.l}) should be odd")
        self.assertTrue(
            number.isPrime(self.l,
                           false_positive_prob=vdf_lib._CHALLENGE_L_FALSE_POSITIVE_PROB),
            f"Challenge l ({self.l}) should be a probable prime"
        )

    def test_vdf_verification_valid(self):
        """Test successful VDF verification with correct parameters."""
        print("\nRunning test_vdf_verification_valid...")
        is_valid = vdf_lib.verify_wesolowski_proof(self.N, self.g, self.T, self.y, self.pi)
        self.assertTrue(is_valid, "VDF verification failed for valid inputs")

    def test_vdf_verification_invalid_proof(self):
        """Test VDF verification failure with an incorrect proof."""
        print("\nRunning test_vdf_verification_invalid_proof...")
        invalid_pi = (self.pi + 1) % self.N
        if invalid_pi == 0: invalid_pi = 1 # Avoid proof being 0 if N is small
        is_valid = vdf_lib.verify_wesolowski_proof(self.N, self.g, self.T, self.y, invalid_pi)
        self.assertFalse(is_valid, "VDF verification succeeded for invalid proof")

    def test_vdf_verification_invalid_output(self):
        """Test VDF verification failure with an incorrect output y."""
        print("\nRunning test_vdf_verification_invalid_output...")
        invalid_y = (self.y + 1) % self.N
        # Recompute proof for invalid y to ensure l changes, making verification fail robustly
        # Note: This assumes verify doesn't recalculate the proof, only l based on y
        is_valid = vdf_lib.verify_wesolowski_proof(self.N, self.g, self.T, invalid_y, self.pi)
        self.assertFalse(is_valid, "VDF verification succeeded for invalid output y")

    def test_vdf_verification_invalid_time(self):
        """Test VDF verification failure with an incorrect time T."""
        print("\nRunning test_vdf_verification_invalid_time...")
        invalid_T = self.T + 1
        # Verification uses T to calculate r = 2^T mod l. l also depends on T.
        is_valid = vdf_lib.verify_wesolowski_proof(self.N, self.g, invalid_T, self.y, self.pi)
        self.assertFalse(is_valid, "VDF verification succeeded for invalid time T")

    def test_proof_generation_uses_consistent_challenge(self):
        """generate_wesolowski_proof's l must match a direct hash_for_challenge_l call."""
        print("\nRunning test_proof_generation_uses_consistent_challenge...")
        expected_l = vdf_lib.hash_for_challenge_l(self.g, self.y, self.T)
        self.assertEqual(self.l, expected_l,
                          "l returned by generate_wesolowski_proof must match hash_for_challenge_l")
        # The verifier independently recomputes l from the public transcript (g, y, T);
        # it must derive the identical challenge used during proof generation.
        l_recomputed_for_verification = vdf_lib.hash_for_challenge_l(self.g, self.y, self.T)
        self.assertEqual(expected_l, l_recomputed_for_verification,
                          "Challenge derivation must be consistent between proving and verifying")

    def test_mathematical_verification_independent(self):
        """Independently reconstruct the Wesolowski equation without calling verify_wesolowski_proof."""
        print("\nRunning test_mathematical_verification_independent...")
        q = (1 << self.T) // self.l
        r = (1 << self.T) % self.l
        self.assertEqual(self.pi, pow(self.g, q, self.N),
                          "pi should equal g^q mod N where q = floor(2^T / l)")
        reconstructed_y = (pow(self.pi, self.l, self.N) * pow(self.g, r, self.N)) % self.N
        self.assertEqual(self.y, reconstructed_y,
                          "y must equal (pi^l * g^r) mod N where r = 2^T mod l")

    def test_randomized_round_trips(self):
        """Randomized end-to-end round trips: fresh modulus, evaluate, prove, verify."""
        print("\nRunning test_randomized_round_trips...")
        rng = random.Random(2024)
        prime_len = TEST_N_BITS // 2
        for i in range(20):
            N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
            g = 2
            T = rng.randint(1, 50)
            y = vdf_lib.evaluate_vdf(N, g, T)
            pi, l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
            is_valid = vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
            self.assertTrue(is_valid, f"Round trip {i} failed for N={N}, T={T}")


class TestSmallModulusRobustness(unittest.TestCase):
    """Tests using intentionally small/invalid composite moduli (N=15, 21, 35).

    The Wesolowski verification identity y == (pi^l * g^r) mod N holds as a
    plain modular-arithmetic identity regardless of N's factorization, so an
    honestly-computed proof is expected to verify even for these toy moduli.
    The important robustness property is that no function raises an
    unexpected exception, and that a tampered proof is still rejected.
    """

    def test_small_invalid_moduli_no_exceptions(self):
        print("\nRunning test_small_invalid_moduli_no_exceptions...")
        for N in (15, 21, 35):
            with self.subTest(N=N):
                g = 2
                T = 5
                try:
                    y = vdf_lib.evaluate_vdf(N, g, T)
                    pi, l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
                    is_valid = vdf_lib.verify_wesolowski_proof(N, g, T, y, pi)
                except Exception as e:
                    self.fail(f"Unexpected exception for N={N}: {e}")
                self.assertIsInstance(is_valid, bool)
                self.assertTrue(is_valid, f"Honest proof should verify for N={N}")

                tampered_pi = (pi + 1) % N
                try:
                    tampered_valid = vdf_lib.verify_wesolowski_proof(N, g, T, y, tampered_pi)
                except Exception as e:
                    self.fail(f"Unexpected exception verifying tampered proof for N={N}: {e}")
                if tampered_pi != pi:
                    self.assertFalse(tampered_valid,
                                      f"Tampered proof incorrectly verified as VALID for N={N}")


class TestHashForChallengeL(unittest.TestCase):
    """Tests for the hash-to-prime challenge l derivation."""

    def test_l_is_prime(self):
        l = vdf_lib.hash_for_challenge_l(2, 12345, 100)
        self.assertTrue(
            number.isPrime(l,
                           false_positive_prob=vdf_lib._CHALLENGE_L_FALSE_POSITIVE_PROB),
            f"l ({l}) should be a probable prime"
        )

    def test_l_is_deterministic(self):
        l1 = vdf_lib.hash_for_challenge_l(2, 99999, 200)
        l2 = vdf_lib.hash_for_challenge_l(2, 99999, 200)
        self.assertEqual(l1, l2)

    def test_l_is_256_bits(self):
        l = vdf_lib.hash_for_challenge_l(2, 54321, 50)
        self.assertEqual(l.bit_length(), 256)

    def test_l_is_odd(self):
        l = vdf_lib.hash_for_challenge_l(7, 42, 10)
        self.assertEqual(l % 2, 1)

    def test_l_changes_with_g(self):
        l1 = vdf_lib.hash_for_challenge_l(2, 12345, 100)
        l2 = vdf_lib.hash_for_challenge_l(3, 12345, 100)
        self.assertNotEqual(l1, l2)

    def test_l_changes_with_y(self):
        l1 = vdf_lib.hash_for_challenge_l(2, 111, 100)
        l2 = vdf_lib.hash_for_challenge_l(2, 222, 100)
        self.assertNotEqual(l1, l2)

    def test_l_changes_with_T(self):
        l1 = vdf_lib.hash_for_challenge_l(2, 12345, 100)
        l2 = vdf_lib.hash_for_challenge_l(2, 12345, 101)
        self.assertNotEqual(l1, l2)

    def test_zero_canonical_encoding(self):
        encoded = vdf_lib._encode_int_for_transcript(0)
        self.assertEqual(encoded, b"\x00\x00\x00\x01\x00")
        l = vdf_lib.hash_for_challenge_l(0, 0, 0)
        self.assertEqual(l.bit_length(), 256)
        self.assertTrue(
            number.isPrime(l,
                           false_positive_prob=vdf_lib._CHALLENGE_L_FALSE_POSITIVE_PROB)
        )

    def test_rejects_negative_g(self):
        with self.assertRaises(ValueError):
            vdf_lib.hash_for_challenge_l(-1, 1, 1)

    def test_rejects_negative_y(self):
        with self.assertRaises(ValueError):
            vdf_lib.hash_for_challenge_l(1, -1, 1)

    def test_rejects_negative_T(self):
        with self.assertRaises(ValueError):
            vdf_lib.hash_for_challenge_l(1, 1, -1)

    def test_rejects_non_integer_g(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l("2", 1, 1)

    def test_rejects_non_integer_y(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(1, 2.0, 1)

    def test_rejects_bool_T(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(1, 1, True)

    def test_rejects_bool_T_false(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(1, 1, False)

    def test_rejects_bool_g_true(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(True, 1, 1)

    def test_rejects_bool_g_false(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(False, 1, 1)

    def test_rejects_bool_y_true(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(1, True, 1)

    def test_rejects_bool_y_false(self):
        with self.assertRaises(TypeError):
            vdf_lib.hash_for_challenge_l(1, False, 1)

    def test_encode_int_boundary_values(self):
        """Boundary integers must encode deterministically with no collisions."""
        boundary_values = [0, 1, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**256]
        encodings = set()
        for v in boundary_values:
            enc1 = vdf_lib._encode_int_for_transcript(v)
            enc2 = vdf_lib._encode_int_for_transcript(v)
            self.assertEqual(enc1, enc2, f"encoding of {v} is not deterministic")
            self.assertNotIn(enc1, encodings, f"encoding collision detected for value {v}")
            encodings.add(enc1)
        self.assertEqual(len(encodings), len(boundary_values))

    def test_hash_to_prime_fuzz(self):
        """Fuzz hash_for_challenge_l with randomized valid inputs (fixed seed)."""
        rng = random.Random(1234567)
        bit_choices = [1, 8, 16, 64, 128, 256]
        for i in range(500):
            g = rng.getrandbits(rng.choice(bit_choices))
            y = rng.getrandbits(rng.choice(bit_choices))
            T = rng.randint(0, 10000)
            try:
                l = vdf_lib.hash_for_challenge_l(g, y, T)
            except Exception as e:
                self.fail(f"Unexpected exception on iteration {i} (g={g}, y={y}, T={T}): {e}")
            self.assertIsInstance(l, int)
            self.assertEqual(l.bit_length(), 256)
            self.assertEqual(l % 2, 1)
            self.assertTrue(
                number.isPrime(l, false_positive_prob=vdf_lib._CHALLENGE_L_FALSE_POSITIVE_PROB),
                f"l ({l}) should be a probable prime (iteration {i}, g={g}, y={y}, T={T})"
            )

    def test_hash_for_challenge_l_performance_guard(self):
        """Lightweight regression guard against catastrophic slowdowns. Generous threshold."""
        iterations = 20
        start = time.time()
        for i in range(iterations):
            vdf_lib.hash_for_challenge_l(2, 1000 + i, 100 + i)
        elapsed = time.time() - start
        self.assertLess(
            elapsed, 30.0,
            f"hash_for_challenge_l took {elapsed:.2f}s for {iterations} calls "
            "- possible catastrophic performance regression"
        )

    def test_serialization_ambiguity_prevented(self):
        # Part 1: Legacy raw encoding collides
        legacy_a = (1).to_bytes(1, 'big') + (515).to_bytes(2, 'big')
        legacy_b = (258).to_bytes(2, 'big') + (3).to_bytes(1, 'big')
        self.assertEqual(legacy_a, legacy_b, "Legacy encoding should collide")

        # Part 2: New length-prefixed encoding distinguishes
        new_a = (vdf_lib._encode_int_for_transcript(1)
                 + vdf_lib._encode_int_for_transcript(515))
        new_b = (vdf_lib._encode_int_for_transcript(258)
                 + vdf_lib._encode_int_for_transcript(3))
        self.assertNotEqual(new_a, new_b, "New encoding must distinguish")

        # Part 3: Final l values differ
        l_a = vdf_lib.hash_for_challenge_l(1, 515, 1)
        l_b = vdf_lib.hash_for_challenge_l(258, 3, 1)
        self.assertNotEqual(l_a, l_b)

    def test_counter_exhaustion(self):
        with patch.object(vdf_lib, '_CHALLENGE_L_COUNTER_LIMIT', 3), \
             patch.object(vdf_lib.number, 'isPrime', return_value=False) as mock_prime:
            with self.assertRaises(RuntimeError) as ctx:
                vdf_lib.hash_for_challenge_l(2, 3, 5)
            self.assertIn("exhausting", str(ctx.exception))
            self.assertEqual(mock_prime.call_count, 3)

    def test_isprime_receives_approved_false_positive_prob(self):
        with patch.object(vdf_lib.number, 'isPrime', return_value=True) as mock_prime:
            l = vdf_lib.hash_for_challenge_l(2, 7, 10)
            self.assertEqual(mock_prime.call_count, 1)
            args, kwargs = mock_prime.call_args
            self.assertIsInstance(args[0], int)
            self.assertEqual(args[0].bit_length(), 256)
            self.assertEqual(
                kwargs.get('false_positive_prob'),
                vdf_lib._CHALLENGE_L_FALSE_POSITIVE_PROB
            )

    def test_known_answer_vector(self):
        # Independently computed KAT for g=2, y=7, T=10
        # Method: standalone script using only hashlib + Crypto.Util.number.isPrime,
        # without importing production code.  Independently confirmed prime by
        # OpenSSL (openssl prime <l>).  Fermat checks (bases 2,3,5,7) were run
        # as consistency checks only, not as independent proofs of primality.
        KAT_WINNING_COUNTER = 14
        KAT_DIGEST_HEX = (
            "165f29b867ea1f20edba1611126c199e"
            "07ae9c1d040ce709569ee30692720e58"
        )
        KAT_CANDIDATE_BEFORE_BITS = 10119021083159690304596906782653710839049474926171579399329914665258487778904
        KAT_L = 68015065701817788016382399286997664765684467258991861419058706669215052598873

        # Verify the production implementation returns the expected l
        l = vdf_lib.hash_for_challenge_l(2, 7, 10)
        self.assertEqual(l, KAT_L)

        # Reconstruct transcript prefix in the test
        expected_prefix = (
            b"WESOLOWSKI_CHALLENGE_L_V1"
            + b"\x00\x00\x00\x01\x02"
            + b"\x00\x00\x00\x01\x07"
            + b"\x00\x00\x00\x01\x0a"
        )

        # Verify production encoding matches
        self.assertEqual(vdf_lib._encode_int_for_transcript(2),
                         b"\x00\x00\x00\x01\x02")
        self.assertEqual(vdf_lib._encode_int_for_transcript(7),
                         b"\x00\x00\x00\x01\x07")
        self.assertEqual(vdf_lib._encode_int_for_transcript(10),
                         b"\x00\x00\x00\x01\x0a")

        # Verify SHA-256 digest at the winning counter
        counter_bytes = KAT_WINNING_COUNTER.to_bytes(4, byteorder='big')
        digest = hashlib.sha256(expected_prefix + counter_bytes).digest()
        self.assertEqual(digest.hex(), KAT_DIGEST_HEX)

        # Verify candidate derivation
        raw_int = int.from_bytes(digest, byteorder='big')
        self.assertEqual(raw_int, KAT_CANDIDATE_BEFORE_BITS)
        candidate = raw_int | (1 << 255) | 1
        self.assertEqual(candidate, KAT_L)

    def test_round_trip_proof_valid(self):
        N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
        g = 2
        T = TEST_T
        y = vdf_lib.evaluate_vdf(N, g, T)
        pi, l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
        self.assertTrue(vdf_lib.verify_wesolowski_proof(N, g, T, y, pi))

    def test_legacy_proof_rejected(self):
        def legacy_hash_for_challenge_l(g, y, T):
            hasher = hashlib.sha256()
            g_bytes = g.to_bytes(
                (g.bit_length() + 7) // 8 if g != 0 else 1, byteorder='big')
            y_bytes = y.to_bytes(
                (y.bit_length() + 7) // 8 if y != 0 else 1, byteorder='big')
            T_bytes = T.to_bytes(
                (T.bit_length() + 7) // 8 if T != 0 else 1, byteorder='big')
            hasher.update(g_bytes)
            hasher.update(y_bytes)
            hasher.update(T_bytes)
            return int.from_bytes(hasher.digest(), byteorder='big') | 1

        # Use 512-bit N and T=300 so that 2^T > l (~256 bits).
        # With T <= 256, floor(2^T / l) = 0 for all l, making every
        # proof trivially pi=1 regardless of the l derivation method.
        legacy_n_bits = 512
        N = vdf_lib.generate_rsa_modulus_for_setup(legacy_n_bits // 2)
        g = 2
        T = 300
        y = vdf_lib.evaluate_vdf(N, g, T)

        legacy_l = legacy_hash_for_challenge_l(g, y, T)
        legacy_q = (1 << T) // legacy_l
        legacy_pi = pow(g, legacy_q, N)

        is_valid = vdf_lib.verify_wesolowski_proof(N, g, T, y, legacy_pi)
        self.assertFalse(is_valid, "Legacy proof should be rejected")


class TestVDFCorruptedFileWorkflows(unittest.TestCase):
    """End-to-end negative tests: missing/empty/malformed parameter and output files.

    Uses isolated temporary files via --params-file / --output-file so
    the default data/vdf_params.txt is never touched.
    """

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="vdf_corrupt_test_")
        self._params = os.path.join(self._tmpdir, "vdf_params.txt")
        self._output = os.path.join(self._tmpdir, "vdf_output.txt")

    def tearDown(self):
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_eval_fails_on_missing_params_file(self):
        """eval.py must fail safely when params file is absent."""
        missing = os.path.join(self._tmpdir, "nonexistent.txt")
        stdout, stderr, returncode = run_script(
            VDF_EVAL_SCRIPT,
            args=["--params-file", missing, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("not found", stdout)

    def test_eval_fails_on_empty_params_file(self):
        """eval.py must fail safely when params file is empty."""
        with open(self._params, "w") as f:
            pass
        stdout, stderr, returncode = run_script(
            VDF_EVAL_SCRIPT,
            args=["--params-file", self._params, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("corrupted", stdout)

    def test_eval_fails_on_malformed_params_file(self):
        """eval.py must fail safely when params file has non-integer content."""
        with open(self._params, "w") as f:
            f.write("not_a_number\nalso_not\nnope\n")
        stdout, stderr, returncode = run_script(
            VDF_EVAL_SCRIPT,
            args=["--params-file", self._params, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("corrupted", stdout)

    def test_eval_fails_on_partially_non_integer_params_file(self):
        """eval.py must fail safely when only some params lines are non-integer."""
        with open(self._params, "w") as f:
            f.write("123\nabc\n456\n")
        stdout, stderr, returncode = run_script(
            VDF_EVAL_SCRIPT,
            args=["--params-file", self._params, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("corrupted", stdout)

    def test_vrfy_fails_on_missing_params_file(self):
        """vrfy.py must fail safely when params file is absent."""
        missing = os.path.join(self._tmpdir, "nonexistent.txt")
        stdout, stderr, returncode = run_script(
            VDF_VRFY_SCRIPT,
            args=["--params-file", missing, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("not found", stdout)

    def test_vrfy_fails_on_missing_output_file(self):
        """vrfy.py must fail safely when output file is absent."""
        generate_test_vdf_params(self._params, TEST_N_BITS, TEST_T)
        missing = os.path.join(self._tmpdir, "no_output.txt")
        stdout, stderr, returncode = run_script(
            VDF_VRFY_SCRIPT,
            args=["--params-file", self._params, "--output-file", missing],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("not found", stdout)

    def test_vrfy_fails_on_malformed_output_file(self):
        """vrfy.py must fail safely when output file has non-integer content."""
        generate_test_vdf_params(self._params, TEST_N_BITS, TEST_T)
        with open(self._output, "w") as f:
            f.write("not_a_number\n123\n")
        stdout, stderr, returncode = run_script(
            VDF_VRFY_SCRIPT,
            args=["--params-file", self._params, "--output-file", self._output],
            timeout=30)
        self.assertNotEqual(returncode, 0)
        self.assertIn("corrupted", stdout)


# --- Main Execution ---

if __name__ == '__main__':
    print(f"--- Running VDF Tests from: {os.getcwd()} ---")
    print(f"--- Project Root detected as: {PROJECT_ROOT} ---")
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTest(loader.loadTestsFromTestCase(TestVDFWorkflow))
    suite.addTest(loader.loadTestsFromTestCase(TestVDFLibrary))
    suite.addTest(loader.loadTestsFromTestCase(TestSmallModulusRobustness))
    suite.addTest(loader.loadTestsFromTestCase(TestHashForChallengeL))
    suite.addTest(loader.loadTestsFromTestCase(TestVDFCorruptedFileWorkflows))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        sys.exit(1) # Exit with error code if tests fail