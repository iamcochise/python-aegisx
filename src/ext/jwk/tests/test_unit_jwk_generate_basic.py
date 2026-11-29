from typing import Literal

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


def test_generate_symmetric_sync_enc():
    k = jwk.symmetric(length=32, use='enc')
    assert isinstance(k, JSONWebKey)
    assert k.is_symmetric()
    assert not k.can_sign()
    assert k.can_encrypt()


@pytest.mark.asyncio
async def test_generate_symmetric_enc():
    k = jwk.symmetric(length=32, use='enc')
    assert isinstance(k, JSONWebKey)
    assert k.is_symmetric()
    assert not k.can_sign()
    assert k.can_encrypt()


def test_generate_symmetric_sync_sig():
    k = jwk.symmetric(length=32, use='sig')
    assert isinstance(k, JSONWebKey)
    assert k.is_symmetric()
    assert k.can_sign()
    assert not k.can_encrypt()

@pytest.mark.asyncio
async def test_generate_symmetric_sig():
    k = await jwk.symmetric(length=32, use='sig', sync=False)
    assert isinstance(k, JSONWebKey)
    assert k.is_symmetric()
    assert k.can_sign()
    assert not k.can_encrypt()


@pytest.mark.parametrize("alg", ['ML-DSA-44', 'ML-DSA-67', 'ML-DSA-87'])
def test_generate_dilithium_sync(alg: Literal['ML-DSA-44', 'ML-DSA-67', 'ML-DSA-87']):
    k = jwk.dilithium(alg)
    assert isinstance(k, JSONWebKey)
    assert k.can_sign()
    assert not k.can_encrypt()


@pytest.mark.asyncio
@pytest.mark.parametrize("alg", ['ML-DSA-44', 'ML-DSA-67', 'ML-DSA-87'])
async def test_generate_dilithium(alg: Literal['ML-DSA-44', 'ML-DSA-67', 'ML-DSA-87']):
    k = await jwk.dilithium(alg, sync=False)
    assert isinstance(k, JSONWebKey)
    assert k.can_sign()
    assert not k.can_encrypt()