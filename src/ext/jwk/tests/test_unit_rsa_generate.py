import pytest

from aegisx.ext import jwk


def test_generate_sync():
    k = jwk.rsa(length=2048)
    assert isinstance(k, jwk.models.JSONWebKey)
    assert k.kty == 'RSA'
    print(k.model_dump_json(exclude_none=True, indent=4))
    raise Exception

@pytest.mark.asyncio
async def test_generate():
    k = await jwk.rsa(length=2048, sync=False)
    assert isinstance(k, jwk.models.JSONWebKey)