import pytest

from ._authlibcompatibilitytester import AuthlibCompatibilityTester
from ._jwcryptocompatibilitytester import JWCryptoCompatibilityTester
from ._pyjwtcompatibilitytester import PyJWTCompatibilityTester


__all__: list[str] = [
    'authlib',
    'jwcrypto',
    'pyjwt',
]


@pytest.fixture
def authlib() -> AuthlibCompatibilityTester:
    return AuthlibCompatibilityTester()


@pytest.fixture
def jwcrypto() -> JWCryptoCompatibilityTester:
    return JWCryptoCompatibilityTester()


@pytest.fixture
def pyjwt() -> PyJWTCompatibilityTester:
    return PyJWTCompatibilityTester()