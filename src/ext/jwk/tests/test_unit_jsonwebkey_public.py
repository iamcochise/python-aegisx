import pydantic
import pytest

from aegisx.ext.jwk.models import JSONWebKey



def test_properties(k: JSONWebKey):
    a = JSONWebKey.model_validate(k.model_dump(by_alias=True))
    assert a.alg == k.alg
    assert a.crv == k.crv
    assert a.kid == k.kid
    assert a.kty == k.kty
    assert a.use == k.use
    assert a.key_ops == k.key_ops


def test_dumps_and_load(k: JSONWebKey):
    assert k == JSONWebKey.model_validate_json(k.dumps())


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