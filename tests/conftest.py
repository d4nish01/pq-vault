import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pq_vault.api import create_app  # noqa: E402
from pq_vault.tokens import TokenService  # noqa: E402
from pq_vault.vault import Vault  # noqa: E402

PASSWORD = "correct horse battery staple"
CLIENT_ID = "test-client"
CLIENT_SECRET = "test-client-secret"
CLIENT_SCOPES = ["admin", "secrets:read", "secrets:write", "secrets:list"]


@pytest.fixture()
def vault(tmp_path):
    vault = Vault.create(str(tmp_path / "vault.db"), PASSWORD)
    yield vault
    vault.close()


@pytest.fixture()
def other_vault(tmp_path):
    vault = Vault.create(str(tmp_path / "other.db"), PASSWORD)
    yield vault
    vault.close()


@pytest.fixture()
def service(vault):
    return TokenService(vault)


@pytest.fixture()
def client(tmp_path):
    from fastapi.testclient import TestClient

    path = str(tmp_path / "api.db")
    Vault.create(path, PASSWORD).close()
    app = create_app(
        db_path=path,
        password=PASSWORD,
        clients={CLIENT_ID: (CLIENT_SECRET, CLIENT_SCOPES)},
    )
    with TestClient(app) as test_client:
        yield test_client
