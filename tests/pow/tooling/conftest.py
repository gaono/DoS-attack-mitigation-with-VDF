"""Session fixtures of the PoW tooling tests."""

import pytest

from tests.pow.tooling import fake_topology


@pytest.fixture(scope="session", autouse=True)
def _default_fake_topology(tmp_path_factory):
    """OB-7: the record tools read this fake sysfs, never the real host's (fake_topology.py)."""
    fake_topology.build(tmp_path_factory.mktemp("default-sysfs"))
    yield
    fake_topology.clear()
