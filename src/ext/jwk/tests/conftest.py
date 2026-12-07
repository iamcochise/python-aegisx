import pytest

from aegisx.ext import jwk
from aegisx.ext.jwk.testing.fixtures import *


@pytest.fixture
def k() -> jwk.models.JSONWebKey:
    return jwk.rsa(2048)