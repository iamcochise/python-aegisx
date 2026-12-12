import pytest

from aegisx.ext.jose.protocols import ICompatibilityTester
from aegisx.ext.jose.testing.compat import *


@pytest.fixture
def verifier(joserfc: ICompatibilityTester):
    return joserfc


@pytest.fixture
def signer(joserfc: ICompatibilityTester):
    return joserfc