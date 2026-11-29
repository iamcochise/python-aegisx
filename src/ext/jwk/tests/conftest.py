import pytest

from aegisx.ext import jwk


@pytest.fixture
def k() -> jwk.models.JSONWebKey:
    return jwk.rsa(1024)