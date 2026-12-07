import pytest

from aegisx.ext.jose.testing import *
from aegisx.ext.jwk.testing.fixtures import *


@pytest.fixture
def token_str():
    return (
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFt'
        'ZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTn'
        'FmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30'
    )


@pytest.fixture
def token_bytes(token_str: str):
    return token_str.encode()