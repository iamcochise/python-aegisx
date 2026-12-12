import pytest

from ._authlibcompatibilitytester import AuthlibCompatibilityTester
from ._joserfccompatibilitytester import JOSERFCCompatibilityTester
from ._jwcryptocompatibilitytester import JWCryptoCompatibilityTester
from ._pyjwtcompatibilitytester import PyJWTCompatibilityTester


__all__: list[str] = [
    'authlib',
    'joserfc',
    'jwcrypto',
    'pyjwt',
]


@pytest.fixture
def authlib() -> AuthlibCompatibilityTester:
    return AuthlibCompatibilityTester()


@pytest.fixture
def joserfc() -> JOSERFCCompatibilityTester:
    return JOSERFCCompatibilityTester()


@pytest.fixture
def jwcrypto() -> JWCryptoCompatibilityTester:
    return JWCryptoCompatibilityTester()


@pytest.fixture
def pyjwt() -> PyJWTCompatibilityTester:
    return PyJWTCompatibilityTester()