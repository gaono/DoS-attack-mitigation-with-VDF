# tests/dos/server/test_detection_server.py
import unittest
import subprocess
import os
import sys
import time
import socket

import pytest
from contextlib import closing # For reliable socket closing

# Add project root to sys.path to allow importing 'src'
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

def _subprocess_env_with_project_root():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        PROJECT_ROOT + os.pathsep + existing
        if existing
        else PROJECT_ROOT
    )
    return env

# Attempt to import necessary modules from the user's files
try:
    # Assuming the library is correctly placed relative to the project root
    from src.vdf import wesolowski_library as vdf_lib
except ImportError as e:
    print(f"Import Error: {e}. Ensure '{PROJECT_ROOT}' is correct and contains 'src/vdf/wesolowski_library.py'.")
    # Attempt fallback if running directly from tests directory
    try:
        from vdf import wesolowski_library as vdf_lib
    except ImportError:
         print(f"FATAL: Could not import wesolowski_library from expected locations.")
         sys.exit(1) # Exit if library is essential and cannot be found

from src.vdf_selector.stateful_vdf_selector import DEFAULT_INITIAL_BASE_T

# --- Test Configuration ---
TEST_HOST = '127.0.0.1'
TEST_PORT = 65433 # Use a different port than the default server port

# Define paths relative to the project root
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
SERVER_PARAMS_FILE = os.path.join(DATA_DIR, "vdf_params.txt")
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")

# VDF and Server parameters for testing
TEST_N_BITS = 64 # Use small N for faster proof generation in tests
TEST_MAX_CONN = 3
TEST_WINDOW = 5 # seconds
# Derived from the production constant so it can never go stale again.
# (Was a literal 100000, stale since commit 4abe9e7 lowered the base to 1000.)
TEST_BASE_T_DOS = DEFAULT_INITIAL_BASE_T

# Log file names used by the server
# The server's logs go to a per-test directory (--logs-dir), never to <repo>/logs (F-16).
TEST_ATTACK_LOG_NAME = "dos_detection.log"
TEST_CONN_START_LOG_NAME = "connections_start.log"

# Store N and g globally within the class after generation to avoid regenerating per test
TEST_N = None
TEST_G = None

# --- Helper Functions ---

def ensure_dir_exists(directory):
    """Creates a directory if it doesn't exist."""
    abs_dir = os.path.join(PROJECT_ROOT, directory) if not os.path.isabs(directory) else directory
    try:
        os.makedirs(abs_dir, exist_ok=True)
    except OSError as e:
        print(f"Error creating directory {abs_dir}: {e}")
        raise # Re-raise error if directory creation fails, as it's essential

def generate_test_vdf_params(filename, n_bits):
    """
    Generates small VDF parameters (N, g) for testing purposes.
    Stores them globally within the test class to avoid regenerating.
    """
    global TEST_N, TEST_G # Use global vars scoped to this module/class context
    if TEST_N and TEST_G: # Only generate once per test suite run
        return TEST_N, TEST_G

    print(f"Generating temporary VDF parameters for testing (N={n_bits} bits)...")
    ensure_dir_exists(os.path.dirname(filename))
    try:
        prime_len = n_bits // 2
        N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        g = 2 # Use fixed g=2 as in the library
        # Write N and g to the file the server expects
        with open(filename, "w") as f:
            f.write(f"{N}\n")
            f.write(f"{g}\n")
        print(f"Saved test parameters (N, g) to {filename}")
        TEST_N, TEST_G = N, g # Store generated params globally for this run
        return N, g
    except Exception as e:
        print(f"FATAL: Error generating test VDF parameters: {e}")
        return None, None

# --- DoS Server Test Class ---

@pytest.fixture(scope="module", autouse=True)
def _module_tmp(tmp_path_factory):
    """A pytest-managed directory for the class-level parameter file (F-16); module
    scope, so it exists before setUpClass runs."""
    TestDoSServer._module_tmp = str(tmp_path_factory.mktemp("detection_server"))


class TestDoSServer(unittest.TestCase):
    """Tests the DoS detection server functionality with per-test isolation."""

    server_process = None # Instance attribute to hold the server process for the current test

    @pytest.fixture(autouse=True)
    def _server_logs_dir(self, tmp_path):
        """Each test's server writes its logs into the test's tmp_path (runs before setUp)."""
        self._logs_dir = str(tmp_path / "server_logs")

    @classmethod
    def setUpClass(cls):
        """
        Set up tasks run once before all tests in this class.
        Generates VDF parameters into an isolated temporary file.
        """
        print("\nSetting up DoS Server Test Class (Generating Params)...")
        cls._test_params_file = os.path.join(cls._module_tmp, "vdf_ds_test_params.txt")
        cls.N, cls.g = generate_test_vdf_params(cls._test_params_file, TEST_N_BITS)
        if not all([cls.N, cls.g]):
            pytest.fail("FATAL: Failed to generate VDF parameters for DoS server tests.")
        print("VDF Parameters generated successfully for test class.")

    @classmethod
    def tearDownClass(cls):
        """
        Tear down tasks run once after all tests in this class are finished.
        Cleans up the isolated temporary parameter file.
        """
        print("\nTearing down DoS Server Test Class (Cleaning Params)...")
        try:
            os.unlink(cls._test_params_file)
        except FileNotFoundError:
            pass
        print("Global Parameter Cleanup complete.")

    def setUp(self):
        """
        Set up tasks run before each individual test method.
        Starts a fresh server process, logging into this test's own directory.
        """
        print(f"\n--- Setting up for test: {self.id()} ---")

        # Command to start the server using test configurations
        server_command = [
            sys.executable, # Use the same Python interpreter running the tests
            DOS_SERVER_SCRIPT,
            '--host', TEST_HOST,
            '--port', str(TEST_PORT),
            '--max-conn', str(TEST_MAX_CONN),
            '--window', str(TEST_WINDOW),
            '--growth-model', 'linear',
            '--params-file', self._test_params_file,
            '--logs-dir', self._logs_dir,
        ]

        print(f"Starting DoS server: {' '.join(map(str, server_command))}")
        try:
            # Start the server process for this test instance
            # Redirect stderr to stdout to capture all output
            self.server_process = subprocess.Popen(
                server_command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                cwd=PROJECT_ROOT,
                env=_subprocess_env_with_project_root()
            )
            # Wait a moment for the server to initialize and bind the port
            time.sleep(2.5) # Increased slightly for stability

            # Check if the server process terminated prematurely
            if self.server_process.poll() is not None:
                # Server died, read output and raise error
                stdout, _ = self.server_process.communicate()
                raise RuntimeError(f"Server failed to start or crashed immediately. Exit code: {self.server_process.returncode}\nOutput:\n{stdout}")

            print(f"DoS server started (PID: {self.server_process.pid}) on {TEST_HOST}:{TEST_PORT}")

        except Exception as e:
             # If setup fails (e.g., server start error), try to kill any zombie process
             if self.server_process and self.server_process.poll() is None:
                 print(f"Error during setup, killing potentially running server process {self.server_process.pid}...")
                 self.server_process.kill()
                 self.server_process.communicate() # Wait for kill
             self.server_process = None # Ensure it's None if setup failed
             # Fail the test immediately, providing the setup error
             self.fail(f"FATAL: Server setup failed for test {self.id()}: {e}")

    def tearDown(self):
        """
        Tear down tasks run after each individual test method.
        Stops the server process started for the test.
        """
        print(f"--- Tearing down after test: {self.id()} ---")
        # Check if the server process exists and is still running
        if self.server_process and self.server_process.poll() is None:
            print(f"Terminating DoS server process (PID: {self.server_process.pid})...")
            self.server_process.terminate() # Ask nicely first
            try:
                # Wait for termination and capture remaining output
                stdout, _ = self.server_process.communicate(timeout=5)
                print("Server terminated.")
            except subprocess.TimeoutExpired:
                # Force kill if terminate didn't work
                print("Server did not terminate gracefully, killing...")
                self.server_process.kill()
                stdout, _ = self.server_process.communicate() # Capture output after kill
                print("Server killed.")
            except Exception as e:
                # Catch other potential errors during communication
                print(f"Error during server termination/communication: {e}")
            self.server_process = None # Ensure reference is cleared
        elif self.server_process:
            print(f"Server process (PID: {self.server_process.pid}) already terminated (exit code: {self.server_process.poll()}).")
            self.server_process = None
        else:
            print("Server process was not started or already cleaned up.")

        # Log cleanup is handled by the setUp method of the *next* test


    # --- Helper Connection Functions ---
    def _connect_and_recv(self, ip=TEST_HOST, port=TEST_PORT, timeout=5):
        """Helper to connect, receive initial data (Welcome or Challenge), and close."""
        data = None
        error = None
        try:
            # Use closing for reliable socket closure even with errors
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                # Increase buffer size for potential VDF challenge string (N can be large)
                data_bytes = s.recv(8192) # Increased buffer
                data = data_bytes.decode('utf-8').strip()
        except socket.timeout:
            error = "timeout"
            # print(f"Socket timeout connecting to {ip}:{port}") # Reduce noise
        except ConnectionRefusedError:
            error = "refused"
            print(f"Connection refused by {ip}:{port} (Is server running?)")
        except ConnectionResetError:
             error = "reset"
             print(f"Connection reset by peer {ip}:{port} (Server might have closed connection).")
        except Exception as e:
            error = f"other: {e}"
            print(f"Socket error in _connect_and_recv: {e}")
        return data, error # Return received data and error status


    # --- Test Methods ---

    def test_dos_basic_connection(self):
        """Test a single connection under the limit receives 'Welcome!'."""
        print("Running test_dos_basic_connection...")
        response, error = self._connect_and_recv()
        self.assertIsNone(error, f"Socket error occurred: {error}")
        # Server might close connection quickly after sending Welcome, so check startswith
        self.assertTrue(response and response.startswith("Welcome!"),
                        f"Expected 'Welcome!' but got '{response}'")
        print(f"  Received: {response[:20]}...") # Log truncated response

    def test_dos_rate_limit_triggers_vdf(self):
        """Test exceeding max connections triggers a VDF challenge."""
        print("Running test_dos_rate_limit_triggers_vdf...")
        # Send allowed number of connections (should receive Welcome)
        for i in range(TEST_MAX_CONN):
            response, error = self._connect_and_recv()
            self.assertIsNone(error, f"Socket error on connection {i+1}: {error}")
            self.assertTrue(response and response.startswith("Welcome!"),
                            f"Expected Welcome on conn {i+1}, got '{response}'")
            print(f"  Conn {i+1}: OK (Welcome)")
            time.sleep(0.1) # Small delay between connections

        # This connection (TEST_MAX_CONN + 1) should trigger the VDF challenge
        print(f"  Sending connection {TEST_MAX_CONN + 1} (expecting challenge)...")
        response, error = self._connect_and_recv()
        self.assertIsNone(error, f"Socket error on triggering connection: {error}")
        self.assertTrue(response is not None and response, "Did not receive response on triggering connection.")
        self.assertFalse(response.startswith("Welcome!"),
                         "Received 'Welcome!' when VDF challenge was expected.")

        # Validate VDF challenge format (N,g,T)
        parts = response.split(',')
        self.assertEqual(len(parts), 3,
                         f"Expected 3 parts (N,g,T) in VDF challenge, got {len(parts)}: '{response}'")
        try:
            # Attempt to parse to ensure they are integers
            N_recv, g_recv, T_recv = map(int, parts)
            print(f"  Received VDF challenge: N={N_recv}, g={g_recv}, T={T_recv}")
        except ValueError:
            self.fail(f"VDF challenge parts are not integers: '{response}'")

    def test_dos_vdf_challenge_correct_params(self):
        """Test the VDF challenge uses the correct N, g and the expected initial T."""
        print("Running test_dos_vdf_challenge_correct_params...")
        # Connect up to the limit
        for i in range(TEST_MAX_CONN):
            self._connect_and_recv(); time.sleep(0.1)

        # Trigger the challenge
        print(f"  Sending connection {TEST_MAX_CONN + 1} (expecting challenge)...")
        response, error = self._connect_and_recv()
        self.assertIsNone(error, f"Socket error on triggering connection: {error}")
        self.assertTrue(response is not None and response); self.assertFalse(response.startswith("Welcome!"))

        # Parse and verify challenge parameters
        parts = response.split(','); self.assertEqual(len(parts), 3)
        try:
            N_recv, g_recv, T_recv = map(int, parts)
            # Check N matches the parameters generated for the server (stored in cls.N); the
            # base is the challenge's own input since A25-01, never the file's g (cls.g)
            self.assertEqual(N_recv, self.N, f"Received N {N_recv} != Expected N {self.N}");
            self.assertTrue(2 <= g_recv < self.N and g_recv != self.g,
                            f"Received base {g_recv} is not a per-challenge input")
            # Check T is the expected *first* challenge T (base * 2)
            expected_T = TEST_BASE_T_DOS * 1
            self.assertEqual(T_recv, expected_T,
                             f"Received T {T_recv} != Expected initial challenge T {expected_T}")
            print(f"  Verified VDF challenge params: N={N_recv}, g={g_recv}, T={T_recv}")
        except ValueError:
            self.fail(f"Could not parse VDF challenge parameters: '{response}'")

    def test_dos_vdf_valid_proof_grants_access(self):
        """
        Test sending a correct VDF proof grants access after being challenged.
        Handles the case where the server issues a new challenge on the connection used to send the proof.
        """
        print("Running test_dos_vdf_valid_proof_grants_access...")
        # 1. Trigger the *first* VDF challenge (just to get the IP flagged by the server)
        for i in range(TEST_MAX_CONN + 1):
            response, error = self._connect_and_recv()
            self.assertIsNone(error, f"Socket error establishing connection {i+1}: {error}")
            # We don't need to verify the response here, just set the server state
            time.sleep(0.1)
        print(f"  IP address {TEST_HOST} should now be flagged by the server.")

        # 2. Connect again. This connection attempt WILL receive a challenge.
        #    We must calculate the proof based on THIS specific challenge.
        print("  Connecting again, expecting a challenge for this connection...")
        challenge_response = None
        final_response = None
        error_status = None
        proof_payload_str = None # Store proof for logging/debugging

        try:
            # Use closing for reliable socket management
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
                # Set a reasonable timeout for the entire challenge-response interaction
                # Proof calculation for small N/T should be fast, but add buffer.
                proof_timeout = 45 # seconds
                s.settimeout(proof_timeout)
                print(f"  Connecting to {TEST_HOST}:{TEST_PORT} with timeout {proof_timeout}s...")
                s.connect((TEST_HOST, TEST_PORT))
                print("  Connected. Waiting for challenge...")

                # Receive the challenge specific to THIS connection attempt
                challenge_bytes = s.recv(8192) # Use larger buffer
                challenge_response = challenge_bytes.decode('utf-8').strip()
                self.assertTrue(challenge_response is not None and challenge_response,
                                "Did not receive challenge response on second attempt.")
                self.assertFalse(challenge_response.startswith("Welcome!"),
                                 f"Received Welcome unexpectedly instead of challenge: '{challenge_response}'")
                print(f"  Received challenge for this connection: {challenge_response}")

                # Parse THIS challenge's parameters (N, g, T)
                parts = challenge_response.split(',')
                self.assertEqual(len(parts), 3, f"Invalid challenge format received: '{challenge_response}'")
                N_recv, g_recv, T_recv = map(int, parts)

                # Sanity check N against the globally generated one; the base is the challenge's
                # own input since A25-01, never the file's g
                self.assertEqual(N_recv, self.N, f"Challenge N mismatch: Got {N_recv}, Expected {self.N}")
                self.assertTrue(2 <= g_recv < self.N and g_recv != self.g,
                                f"Challenge base {g_recv} is not a per-challenge input")
                # Note: T_recv here might be higher than the initial challenge T due to repeated connections

                # Calculate the valid VDF proof using THESE parameters (N_recv, g_recv, T_recv)
                print(f"  Calculating VDF proof for T={T_recv} (N={N_recv}, g={g_recv})...")
                start_time = time.time()
                # Use the imported VDF library functions
                y = vdf_lib.evaluate_vdf(N_recv, g_recv, T_recv)
                pi, _ = vdf_lib.generate_wesolowski_proof(N_recv, g_recv, T_recv, y)
                calc_time = time.time() - start_time
                print(f"  Proof calculation took {calc_time:.3f} seconds.")

                # Construct the proof payload string using the correct N, g, T from the received challenge
                proof_payload_str = f"{N_recv},{g_recv},{T_recv},{y},{pi}"
                print(f"  Sending proof: {proof_payload_str[:80]}...") # Log truncated proof

                # Send the calculated proof back to the server
                s.sendall(proof_payload_str.encode('utf-8'))
                print("  Proof sent. Waiting for final response...")

                # Receive the final response from the server (should be Welcome)
                final_response_bytes = s.recv(1024)
                final_response = final_response_bytes.decode('utf-8').strip()
                print(f"  Received final response: '{final_response}'")

        except socket.timeout:
            error_status = "timeout"
            print(f"FATAL: Socket timeout during proof submission phase.")
        except ConnectionRefusedError:
            error_status = "refused"
            print(f"FATAL: Connection refused during proof submission phase.")
        except ConnectionResetError:
             error_status = "reset"
             print(f"FATAL: Connection reset during proof submission phase.")
        except ValueError:
             # Catch potential errors from map(int, parts)
             self.fail(f"FATAL: Could not parse VDF challenge parameters received: '{challenge_response}'")
        except Exception as e:
             # Catch other errors during socket ops or VDF calculation
             error_status = f"other: {e}"
             print(f"FATAL: An exception occurred during proof submission: {e}")
             # Fail the test explicitly with the error
             self.fail(f"FATAL: An unexpected error occurred during proof calculation or sending: {e}")


        # 3. Assert the final outcome of the interaction
        self.assertIsNone(error_status, f"Socket error occurred during proof submission phase: {error_status}")
        self.assertTrue(final_response is not None, "Did not receive final response after sending proof.")
        # Crucial Assertion: Check if the final response is "Welcome!"
        self.assertTrue(final_response.startswith("Welcome!"),
                        f"Did not receive 'Welcome!' after sending valid proof. Got: '{final_response}'. "
                        f"Challenge was: '{challenge_response}'. Proof sent (start): '{proof_payload_str[:80] if proof_payload_str else 'N/A'}'.")
        print("  Successfully received 'Welcome!' after valid proof.")


    def test_dos_vdf_invalid_proof_denies_access(self):
        """Test sending an incorrect VDF proof denies access."""
        print("Running test_dos_vdf_invalid_proof_denies_access...")
        # 1. Trigger the VDF challenge state
        for i in range(TEST_MAX_CONN + 1):
            response, error = self._connect_and_recv()
            self.assertIsNone(error, f"Socket error establishing connection {i+1}: {error}")
            time.sleep(0.1)
        print(f"  IP address {TEST_HOST} should now be flagged.")

        # 2. Connect again, receive the challenge, send invalid proof
        print("  Connecting again, expecting challenge...")
        challenge_response = None
        final_response = None
        error_status = None
        invalid_proof_payload_str = "INVALID_PROOF_DATA" # Placeholder for invalid data

        try:
            with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
                s.settimeout(10) # Shorter timeout ok, no long calc needed
                s.connect((TEST_HOST, TEST_PORT))
                print("  Connected. Waiting for challenge...")

                # Receive the challenge
                challenge_bytes = s.recv(8192)
                challenge_response = challenge_bytes.decode('utf-8').strip()
                self.assertTrue(challenge_response and not challenge_response.startswith("Welcome!"),
                                f"Expected challenge, got '{challenge_response}'")
                print(f"  Received challenge: {challenge_response}")

                try:
                    parts = challenge_response.split(',')
                    if len(parts) == 3:
                        N_recv, g_recv, T_recv = map(int, parts)
                        # Create an invalid proof payload with correct N,g,T but wrong y,pi
                        invalid_proof_payload_str = f"{N_recv},{g_recv},{T_recv},1,1" # Invalid y=1, pi=1
                    else:
                        # If challenge format is weird, send simple invalid string
                        invalid_proof_payload_str = "INVALID_CHALLENGE_FORMAT_RECEIVED"
                except ValueError:
                     invalid_proof_payload_str = "INVALID_CHALLENGE_PARAMS_RECEIVED"


                print(f"  Sending invalid proof: {invalid_proof_payload_str}")
                s.sendall(invalid_proof_payload_str.encode('utf-8'))

                # Receive final response (should be error or empty if connection closed)
                final_response_bytes = s.recv(1024)
                final_response = final_response_bytes.decode('utf-8').strip()
                print(f"  Received final response: '{final_response}'")

        except socket.timeout: error_status = "timeout"
        except ConnectionRefusedError: error_status = "refused"
        except ConnectionResetError:
             error_status = "reset" # Server likely closed connection on invalid proof
             print("  Connection reset by server (expected behavior for invalid proof).")
        except Exception as e: error_status = f"other: {e}"

        # 3. Assert outcome
        # Socket errors like reset are acceptable here as server might just close conn
        if error_status and error_status != "reset":
             self.fail(f"Unexpected socket error occurred: {error_status}")

        # Check we did NOT get Welcome
        self.assertFalse(final_response and final_response.startswith("Welcome!"),
                         f"Received 'Welcome!' after sending INVALID proof. Final response: '{final_response}'")

        # Check if we got an expected error message OR if the connection was closed (empty response)
        if final_response:
            # Server should ideally send an error message
            self.assertTrue("Invalid VDF proof" in final_response or "Could not parse" in final_response,
                            f"Expected error message for invalid proof but got: '{final_response}'")
            print(f"  Received expected error/denial message: '{final_response}'")
        else:
            # Or server might just close the connection without response
            print("  Received no final response (connection likely closed by server), access denied as expected.")


    def test_dos_logging_attack_detected(self):
        """Check if attack detection (first time flagged) is logged correctly."""
        print("Running test_dos_logging_attack_detected...")
        # Trigger the attack detection by exceeding max_conn
        for i in range(TEST_MAX_CONN + 1):
            self._connect_and_recv(); time.sleep(0.1)

        # Give server a moment to process the last connection and write the log
        time.sleep(1)

        # Verify the attack log file exists and contains expected content
        TEST_ATTACK_LOG = os.path.join(self._logs_dir, TEST_ATTACK_LOG_NAME)
        self.assertTrue(os.path.exists(TEST_ATTACK_LOG),
                        f"Attack log file '{TEST_ATTACK_LOG}' not found.")
        log_content = ""
        try:
            with open(TEST_ATTACK_LOG, "r") as f: log_content = f.read()
        except Exception as e:
            self.fail(f"Failed to read attack log file {TEST_ATTACK_LOG}: {e}")

        # Check for key phrases indicating attack detection
        self.assertIn("DoS Attack Detected", log_content,
                      f"Log file '{TEST_ATTACK_LOG}' does not contain 'DoS Attack Detected'")
        self.assertIn(f"IP={TEST_HOST}", log_content,
                      f"Log file '{TEST_ATTACK_LOG}' does not contain expected IP '{TEST_HOST}'")
        # Check if the expected *first* challenge T (base * 2) is logged
        expected_T = TEST_BASE_T_DOS * 1
        self.assertIn(f"Challenge T={expected_T}", log_content,
                      f"Log file '{TEST_ATTACK_LOG}' does not contain expected initial Challenge T '{expected_T}'")
        # Check the connection count logged at detection time
        expected_count = TEST_MAX_CONN + 1
        self.assertIn(f"Count={expected_count}", log_content,
                       f"Log file '{TEST_ATTACK_LOG}' does not contain expected Count '{expected_count}'")
        print(f"  Found expected attack detection log in {TEST_ATTACK_LOG}")


    def test_dos_logging_connection_sequence(self):
        """Check if connections are logged sequentially in connections_start.log."""
        print("Running test_dos_logging_connection_sequence...")
        # Define number of connections for this specific test
        num_connections = TEST_MAX_CONN + 2 # = 5 for TEST_MAX_CONN=3

        # Make the connections
        for i in range(num_connections):
            try:
                 # Connect briefly, no need to wait for full response, just trigger log
                 with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
                    s.settimeout(2) # Short timeout is sufficient
                    s.connect((TEST_HOST, TEST_PORT))
            except Exception as e:
                # Log potential issues but don't fail the test here, focus is on logs
                print(f"  Note: Socket operation during connection {i+1} resulted in: {e}")
            # No artificial delay needed as setUp/tearDown provide isolation

        # Give server ample time to process connections and write logs
        time.sleep(1.5)

        # Target the connection start log file
        target_log_file = os.path.join(self._logs_dir, TEST_CONN_START_LOG_NAME)
        self.assertTrue(os.path.exists(target_log_file),
                        f"Connection start log file '{target_log_file}' not found.")

        seq_nums_found = []
        log_lines = []
        try:
            # Read all lines from the log file
            with open(target_log_file, "r") as f: log_lines = f.readlines()
        except Exception as e:
            self.fail(f"Failed to read connection start log file {target_log_file}: {e}")

        # Filter out non-connection start lines (e.g., config messages) more carefully
        connection_start_lines = [
            line for line in log_lines
            if f"IP={TEST_HOST}" in line and "Connection Start:" in line and "SeqNum=" in line
        ]

        # Parse sequence numbers from the relevant lines
        for line in connection_start_lines:
            try:
                # Find the SeqNum part robustly (e.g., "SeqNum=X,")
                parts = line.split(',')
                for part in parts:
                    part_clean = part.strip()
                    if part_clean.startswith("SeqNum="):
                        seq_num_str = part_clean.split('=')[1]
                        seq_nums_found.append(int(seq_num_str))
                        break # Found SeqNum for this line
            except (IndexError, ValueError, Exception) as e:
                # Log parsing warnings but continue
                print(f"Warning: Could not parse SeqNum from line: '{line.strip()}' - Error: {e}")

        # Define the expected sequence of numbers for this test run
        expected_seq_nums = list(range(1, num_connections + 1)) # Should be [1, 2, 3, 4, 5]

        # Sort found numbers as thread execution/logging order isn't strictly guaranteed
        # Compare the sorted list of found numbers with the expected list
        self.assertListEqual(sorted(seq_nums_found), expected_seq_nums,
                             f"Expected sequence numbers {expected_seq_nums} in {target_log_file}, "
                             f"but found {sorted(seq_nums_found)}. "
                             f"Relevant Log content:\n{''.join(connection_start_lines)}")
        print(f"  Verified connection sequence logging in {target_log_file}")


# --- Main Execution ---

if __name__ == '__main__':
    # Perform pre-checks before attempting to run tests
    if not os.path.exists(DOS_SERVER_SCRIPT):
        print(f"FATAL ERROR: Server script '{DOS_SERVER_SCRIPT}' not found. Aborting tests.")
        sys.exit(1)
    if 'vdf_lib' not in globals():
         print(f"FATAL ERROR: VDF library could not be imported. Aborting tests.")
         sys.exit(1)

    print(f"--- Running DoS Server Tests from: {os.getcwd()} ---")
    print(f"--- Project Root detected as: {PROJECT_ROOT} ---")
    print(f"--- Server Script: {DOS_SERVER_SCRIPT} ---")
    print(f"--- Test Config: HOST={TEST_HOST}, PORT={TEST_PORT}, MAX_CONN={TEST_MAX_CONN}, WINDOW={TEST_WINDOW}, BASE_T={TEST_BASE_T_DOS} ---")

    # The tests use pytest fixtures (tmp_path) for every file they write.
    sys.exit(pytest.main([__file__, "-v"]))