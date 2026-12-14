import pydantic
import pytest
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64encode

from aegisx.ext import jwk
from aegisx.ext.jwk import JSONWebKey


def test_parse_jwk_x5c(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    x509_selfsigned_key.root.model_validate({
        **x509_selfsigned_key.model_dump(by_alias=True),
        'x5c': [x509_selfsigned_crt]
    })


def test_x5c_requires_at_least_one_item(
    x509_selfsigned_key: JSONWebKey
):
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': []
        })


def test_symmetric_key_can_not_have_x5c(x509_selfsigned_crt: bytes):
    k = jwk.symmetric(32, use='sig')
    with pytest.raises(pydantic.ValidationError):
        k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt]
        })


def test_public_key_must_match_x5c_leaf(x509_selfsigned_crt: bytes):
    k = jwk.ec()
    with pytest.raises(pydantic.ValidationError):
        k.model_validate({
            **k.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt]
        })


def test_parse_jwk_x5c_must_match_x5t(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    k = x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
    })
    assert k.x5c
    x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
            'x5t': b64encode(k.x5c[0].thumbprint('sha1'), encoder=str)
    })
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
                **x509_selfsigned_key.model_dump(by_alias=True),
                'x5c': [x509_selfsigned_crt],
                'x5t': Base64(b'0' * 20) # SHA-1 length is enforced
        })


def test_parse_jwk_x5c_must_match_x5t_sha256(
    x509_selfsigned_crt: bytes,
    x509_selfsigned_key: JSONWebKey
):
    k = x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
    })
    assert k.x5c
    x509_selfsigned_key.root.model_validate({
            **x509_selfsigned_key.model_dump(by_alias=True),
            'x5c': [x509_selfsigned_crt],
            'x5t#S256': b64encode(k.x5c[0].thumbprint('sha256'), encoder=str)
    })
    with pytest.raises(pydantic.ValidationError):
        x509_selfsigned_key.root.model_validate({
                **x509_selfsigned_key.model_dump(by_alias=True),
                'x5c': [x509_selfsigned_crt],
                'x5t#S256': Base64(b'0' * 32) # SHA-256 length is enforced
        })