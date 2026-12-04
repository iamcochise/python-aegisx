from typing import Any

import pydantic
import pytest
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64encode
from libcanonical.utils.encoding import b64encode_json

from aegisx.ext.jose.models import Signature


def test_initialize_empty():
    sig = Signature(header={'alg': 'RS256'}) # type: ignore
    assert str(sig.alg) == 'RS256'
    assert not sig.is_signed()


@pytest.mark.parametrize("v", [ # type: ignore
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30',
    b'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30'
])
def test_initialize_from_compact(v: bytes | str):
    sig = Signature.model_validate(v)
    assert not sig.is_detached()
    assert str(sig.alg) == 'HS256'
    assert sig.is_jwt()
    assert sig.typ == 'JWT'


@pytest.mark.parametrize("v", [ # type: ignore
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30',
    b'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30'
])
def test_initialize_compact_detached(v: bytes | str):
    sig = Signature.model_validate(v)
    assert sig.is_detached()


def test_initialize_empty_protected():
    sig = Signature.model_validate({
        'protected': b64encode(b'{"alg":"RS256"}', encoder=str),
    })
    assert str(sig.alg) == 'RS256'


def test_b64_false_is_not_encoded():
    sig = Signature.model_validate({
        'protected': b64encode(b'{"alg":"RS256","b64": false, "crit": ["b64"]}', encoder=str),
    })
    assert str(sig.alg) == 'RS256'
    assert not sig.is_encoded()


@pytest.mark.parametrize("claims", [ # type: ignore
    'foo.bar.baz.taz',
    {'signature': Base64(b'foo')}, # Signature but no algorithm.
    {'signature': Base64(b'foo'), 'header': {'alg': 'RS256'}, 'protected': None}, # Invalid protected value.
    {'signature': Base64(b'foo'), 'header': None, 'protected': b64encode_json({"alg":"RS256"}, encoder=str)}, # Invalid unprotected value.
    {'signature': Base64(b'foo'), 'header': None, 'protected': b64encode_json({"alg":"RS256"})}, # Invalid unprotected value.
    {'header': {'alg':'RS257'}, 'signature': Base64(b'foo')}, # Invalid algorithm
    { # non-disjoint headers
        'header': {'alg':'RS256','typ': 'jwt'},
        'protected': b64encode_json({'typ': 'jwt'}, encoder=str),
        'signature': Base64(b'foo')
    }, 
    {'header': {'alg':'RS256','crit': ['foo']}, 'signature': Base64(b'foo')},
    {'header': {'alg':'RS256','crit': ['b64'], 'typ': 'JWT', 'b64': False}, 'signature': Base64(b'foo')},
])
def test_invalid_parameters_raise_validationerror(
    claims: dict[str, Any]
):
    with pytest.raises(pydantic.ValidationError):
        Signature.model_validate(claims)



@pytest.mark.parametrize("b64", [True, False])
def test_b64_must_set_crit_if_set(b64: bool):
    with pytest.raises(pydantic.ValidationError):
        Signature.model_validate({
            'header': {'alg': 'RS256'},
            'protected': {'b64': b64}
        })


@pytest.mark.parametrize("b64", [True, False])
def test_b64_must_be_in_protected(b64: bool):
    Signature.model_validate({
        'protected': {'alg': 'RS256', 'b64': b64, 'crit': ['b64']}
    })
    with pytest.raises(pydantic.ValidationError, match='.*The "b64" JWS header parameter must be in the protected header'):
        Signature.model_validate({
            'header': {'alg': 'RS256', 'b64': b64, 'crit': ['b64']}
        })


def test_crit_must_be_in_protected():
    Signature.model_validate({
        'protected': {'alg': 'RS256', 'crit': ['foo'], 'foo': 1}
    })
    with pytest.raises(pydantic.ValidationError):
        Signature.model_validate({
            'header': {'alg': 'RS256', 'crit': ['foo'], 'foo': 1}
        })