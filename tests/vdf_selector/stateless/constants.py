# Test-only constants for stateless VDF selector tests.

from src.vdf_selector.constants import MASTER_KEY_SIZE

TEST_MASTER_KEY = b"\x00" * MASTER_KEY_SIZE
TEST_EPOCH_DURATION_SECONDS = 5
TEST_ACCEPTED_EPOCH_COUNT = 3
TEST_SCOPE_ID = "test-scope"
TEST_POLICY_VERSION = 1
TEST_PARAMETER_VERSION = 1
TEST_CLIENT_BINDING_STRATEGY = "ip-prefix"
