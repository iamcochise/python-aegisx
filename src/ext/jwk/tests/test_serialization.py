import json
from typing import Callable

import pydantic
import pytest

from aegisx.ext import jwk
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.utils import KeyParser
from aegisx.ext.jwk.models import EncryptionResult
from aegisx.ext.jwk.models import JSONWebKey


@pytest.mark.parametrize("k1", [
    jwk.ec(),
    jwk.rsa(2048),
    jwk.dilithium(alg='ML-DSA-44'),
    jwk.dilithium(alg='ML-DSA-65'),
    jwk.dilithium(alg='ML-DSA-87'),
    jwk.ec('Ed448'),
    jwk.ec('Ed25519'),
    jwk.ec('X448'),
    jwk.ec('X25519'),
])
def test_serialize_to_pem(k1: JSONWebKey):
    k2 = JSONWebKey.parse(k1.pem())
    assert k2.thumbprint() == k1.thumbprint()
    if not k1.is_symmetric():
        k3 = k1.as_public()
        k4 = JSONWebKey.model_validate({'pem': k3.pem()})
        assert k3.thumbprint() == k4.thumbprint()


@pytest.mark.parametrize("k,crv", [
    (jwk.ec('P-256'), 'P-256'),
    (jwk.ec('P-384'), 'P-384'),
    (jwk.ec('P-521'), 'P-521'),
    (jwk.ec('B-256'), 'B-256'),
    (jwk.ec('B-384'), 'B-384'),
    (jwk.ec('B-512'), 'B-512'),
    (jwk.ec('Ed448'), 'Ed448'),
    (jwk.ec('Ed25519'), 'Ed25519'),
    (jwk.ec('X448'), 'X448'),
    (jwk.ec('X25519'), 'X25519'),
])
def test_curve_name_is_properly_serialized(k: JSONWebKey, crv: str):
    d = k.dump()
    assert str(d.get('crv')) == crv

    d = json.loads(k.dumps())
    assert d.get('crv') == crv


@pytest.mark.parametrize("k1", [
    jwk.ec(),
    jwk.rsa(2048),
    jwk.dilithium(alg='ML-DSA-44'),
    jwk.dilithium(alg='ML-DSA-65'),
    jwk.dilithium(alg='ML-DSA-87'),
    jwk.ec('Ed448'),
    jwk.ec('Ed25519'),
    jwk.ec('X448'),
    jwk.ec('X25519'),
    jwk.symmetric(32, use='sig'),
    jwk.symmetric(32, use='enc'),
])
def test_serialize_to_json(k1: JSONWebKey):
    k2 = jwk.parse(k1.dumps())
    assert k2.thumbprint() == k1.thumbprint()
    if not k1.is_symmetric():
        k3 = k1.as_public()
        k4 = JSONWebKey.parse(k3.dumps())
        assert k3.thumbprint() == k4.thumbprint()


@pytest.mark.parametrize("k1", [
    jwk.ec(),
    jwk.rsa(2048),
    jwk.dilithium(alg='ML-DSA-44'),
    jwk.dilithium(alg='ML-DSA-65'),
    jwk.dilithium(alg='ML-DSA-87'),
    jwk.ec('Ed448'),
    jwk.ec('Ed25519'),
    jwk.ec('X448'),
    jwk.ec('X25519'),
])
@pytest.mark.parametrize("f", [JSONWebKey.dumps, JSONWebKey.pem])
def test_keyparser(
    f: Callable[[JSONWebKey], str | bytes],
    k1: JSONWebKey
):
    parser = KeyParser()
    k2 = JSONWebKey.model_validate(parser.parse(f(k1)) or {})
    assert k2 is not None
    assert k2.thumbprint() == k1.thumbprint()


@pytest.mark.parametrize("k1", [
    jwk.hpke('HPKE-9-KE'), # ML-KEM-768
    jwk.hpke('HPKE-10-KE'), # ML-KEM-1024
])
def test_serialize_to_pem_hpke(k1: JSONWebKey):
    assert k1.alg
    k2 = JSONWebKey.parse(k1.pem(), alg=str(k1.alg))
    assert k2.thumbprint() == k1.thumbprint()
    if not k1.is_symmetric():
        k3 = k1.as_public()
        k4 = JSONWebKey.parse(k3.pem(), alg=str(k3.alg))
        assert k3.thumbprint() == k4.thumbprint()


def test_epk_must_be_public():
    k = jwk.ec()

    EncryptionResult.model_validate({
        'ct': b'',
        'enc': JSONWebAlgorithm.get('ECDH-ES'),
        'epk': k.as_public()
    })

    with pytest.raises(pydantic.ValidationError):
        EncryptionResult.model_validate({
            'ct': b'',
            'enc': JSONWebAlgorithm.get('ECDH-ES'),
            'epk': k
        })