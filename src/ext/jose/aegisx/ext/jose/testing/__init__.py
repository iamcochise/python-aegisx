import pytest

from ._jwcryptocompatibilitytester import JWCryptoCompatibilityTester


__all__: list[str] = [
    'jwcrypto',
]


@pytest.fixture
def jwcrypto() -> JWCryptoCompatibilityTester:
    return JWCryptoCompatibilityTester()