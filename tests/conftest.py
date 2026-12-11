import pytest

from hpqchat.identity import Identity


@pytest.fixture(scope="session")
def server_identity():
    return Identity.generate()


@pytest.fixture(scope="session")
def client_identity():
    return Identity.generate()
