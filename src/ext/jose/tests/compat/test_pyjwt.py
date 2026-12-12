import pytest

from aegisx.ext.jose.protocols import ICompatibilityTester
from aegisx.ext.jose.testing.compat import *


@pytest.fixture
def verifier(pyjwt: ICompatibilityTester):
    return pyjwt


@pytest.fixture
def signer(pyjwt: ICompatibilityTester):
    return pyjwt