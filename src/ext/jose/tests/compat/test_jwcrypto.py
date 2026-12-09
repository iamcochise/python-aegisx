import pytest

from aegisx.ext.jose.protocols import ICompatibilityTester
from aegisx.ext.jose.testing.compat import *


@pytest.fixture
def verifier(jwcrypto: ICompatibilityTester):
    return jwcrypto


@pytest.fixture
def signer(jwcrypto: ICompatibilityTester):
    return jwcrypto