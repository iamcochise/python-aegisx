import json

import pytest

from aegisx.ext import jwk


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
def test_serialize_to_pem(k1: jwk.JSONWebKey):
    k2 = jwk.JSONWebKey.model_validate({'pem': k1.pem()})
    assert k2.thumbprint() == k1.thumbprint()
    if not k1.is_symmetric():
        k3 = k1.as_public()
        k4 = jwk.JSONWebKey.model_validate({'pem': k3.pem()})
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
def test_curve_name_is_properly_serialized(k: jwk.JSONWebKey, crv: str):
    d = k.dump()
    assert str(d.get('crv')) == crv

    d = json.loads(k.dumps())
    assert d.get('crv') == crv