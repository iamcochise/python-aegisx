import pytest

from aegisx.ext import jwk
from aegisx.ext.jwk.models import JSONWebKey


CURVES: list[str] = [
    'P-256',
    'P-256K',
    'P-384',
    'P-521',
    # Non standard
    'P-192',
    'P-224',
    'B-256',
    'B-384',
    'B-512',
    'X25519',
    'X448',
    'Ed25519',
    'Ed448',
    'Sr25519',
]


def test_generate_rsa_sync():
    k = jwk.rsa(length=2048, max_age=30)
    assert isinstance(k, JSONWebKey)
    assert k.is_rsa()


@pytest.mark.asyncio
async def test_generate_rsa():
    k = await jwk.rsa(length=2048, sync=False)
    assert k.is_rsa()


@pytest.mark.parametrize('crv', CURVES)
def test_generate_ec_sync(crv: str):
    k = jwk.ec(crv=crv)
    assert isinstance(k, JSONWebKey)


@pytest.mark.asyncio
@pytest.mark.parametrize('crv', CURVES)
async def test_generate_ec(crv: str):
    k = await jwk.ec(crv=crv, sync=False)
    assert isinstance(k, JSONWebKey)
    assert k.is_elliptic_curve()