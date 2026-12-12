import pytest

from aegisx.ext.jose.protocols import ICompatibilityTester
from aegisx.ext.jose.testing.compat import *


@pytest.fixture
def verifier(authlib: ICompatibilityTester):
    return authlib


@pytest.fixture
def signer(authlib: ICompatibilityTester):
    return authlib