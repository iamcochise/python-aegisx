import pytest

from ._jwcryptocompatibilitytester import JWCryptoCompatibilityTester
from ._pyjwtcompatibilitytester import PyJWTCompatibilityTester


__all__: list[str] = [
    'jwcrypto',
    'pyjwt',
]


@pytest.fixture
def jwcrypto() -> JWCryptoCompatibilityTester:
    return JWCryptoCompatibilityTester()


@pytest.fixture
def pyjwt() -> PyJWTCompatibilityTester:
    return PyJWTCompatibilityTester()