from typing import Any

import pytest

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext import jwk


@pytest.mark.parametrize("key_ops", [ # type: ignore
    {'verify'},
    {'decrypt'}
])
def test_sign_requires_keyop_sign(key_ops: set[Any]):
    k = jwk.ec(crv='P-256', key_ops=key_ops)
    with pytest.raises(jwk.types.ForbiddenKeyOperation):
        k.sign(b'Hello world!', alg=JSONWebAlgorithm.get('ES256'))


@pytest.mark.parametrize("key_ops", [ # type: ignore
    {'sign'},
    {'encrypt'},
])
def test_verify_requires_keyop_verify(key_ops: set[Any]):
    k = jwk.ec(crv='P-256', key_ops=key_ops)
    with pytest.raises(jwk.types.ForbiddenKeyOperation):
        k.verify(b'Signature', b'Hello world!', alg=JSONWebAlgorithm.get('ES256'))


def test_can_sign():
    k = jwk.ec(crv='P-256', key_ops={'verify'})
    assert not k.can_sign()