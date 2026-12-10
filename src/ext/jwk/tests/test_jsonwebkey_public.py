import pydantic
import pytest
from libcanonical.types import Base64

from aegisx.ext import jwk
from aegisx.ext.jwk.models import JSONWebKey



def test_properties(k: JSONWebKey):
    a = JSONWebKey.model_validate(k.model_dump(by_alias=True))
    assert a.alg == k.alg
    assert a.crv == k.crv
    assert a.kid == k.kid
    assert a.kty == k.kty
    assert a.use == k.use
    assert a.key_ops == k.key_ops
    assert a.x5c == k.x5c
    assert a.x5u == k.x5u
    assert a.x5t == k.x5t
    assert a.x5t_sha256 == k.x5t_sha256


def test_dumps_and_load(k: JSONWebKey):
    assert k == JSONWebKey.model_validate_json(k.dumps())


def test_dumps_uses_aliases(k: JSONWebKey):
    k = k.copy()
    k.root.x5t_s256 = Base64(b'Hello world!')
    assert 'x5t#S256' in k.dumps()
    assert 'x5t#S256' in k.dump()


def test_sign_with_undiscoverable_alg_raises_valueerror(k: JSONWebKey):
    with pytest.raises(ValueError):
        k.sign(b'')


def test_verify_with_undiscoverable_alg_raises_valueerror(k: JSONWebKey):
    with pytest.raises(ValueError):
        k.verify(b'', b'')


@pytest.mark.parametrize("use,key_ops", [
    ['sig', {'encrypt'}],
    ['enc', {'sign'}],
    ['sig', {'deriveBits'},],
    ['enc', {'deriveKey'},]
])
def test_use_must_match_key_ops(k: JSONWebKey, use: str, key_ops: set[str]):
    with pytest.raises(pydantic.ValidationError):
        JSONWebKey.model_validate({
            **k.model_dump(by_alias=True),
            'use': use,
            'key_ops': key_ops
        })


def test_is_qualified():
    k1 = jwk.ec()
    assert not k1.is_qualified()
    k2 = JSONWebKey.model_validate({
        **k1.model_dump(by_alias=True),
        'alg': 'ES256',
        'key_ops': {'sign'}
    })
    assert k2.is_qualified()