from typing import Any

import jwcrypto.jwk
import jwcrypto.jws
import pytest

from aegisx.ext import jose


def create_compact_jws(
    key_params: dict[str, Any],
    alg: str
):
    k1 = jwcrypto.jwk.JWK.generate(**key_params) # type: ignore
    s1 = jwcrypto.jws.JWS(payload=b'foo')
    s1.add_signature(k1, protected={'alg': alg}) # type: ignore
    t = s1.serialize(compact=True) # type: ignore
    return k1, t, jose.JSONWebKey.model_validate_json(k1.export()), jose.inspect(t)


@pytest.mark.parametrize("key_params", [
    {'kty': 'RSA', 'public_exponent': 65537, 'size': 2048}
])
@pytest.mark.parametrize("alg", ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'])
def test_verify_jwcrypto_rsa_compact(
    key_params: dict[str, Any],
    alg: str
):
    *_, k2, s2 = create_compact_jws(key_params, alg)
    assert isinstance(s2, jose.models.Signature)
    assert str(s2.alg) == alg
    k2.verify(s2.signature, s2.alg.preprocess_payload(s2.payload), alg=s2.alg)


@pytest.mark.parametrize("kty,alg,crv", [
    ('EC', 'ES256K', 'P-256K'),
    ('EC', 'ES256K', 'secp256k1'),
    ('EC', 'ES256', 'P-256'),
    ('EC', 'ES384', 'P-384'),
    ('EC', 'ES512', 'P-521'),
    ('OKP', 'EdDSA', 'Ed448'),
    ('OKP', 'EdDSA', 'Ed25519'),
])
def test_verify_jwcrypto_ec_compact(
    kty: str,
    alg: str,
    crv: str
):
    *_, k2, s2 = create_compact_jws({'kty': kty, 'crv': crv}, alg)
    assert isinstance(s2, jose.models.Signature)
    assert str(s2.alg) == alg
    k2.verify(s2.signature, s2.alg.preprocess_payload(s2.payload), alg=s2.alg)


@pytest.mark.parametrize("key_params", [
    {'kty': 'oct', 'size': 512}
])
@pytest.mark.parametrize("alg", ['HS256', 'HS384', 'HS512'])
def test_verify_jwcrypto_hmac_compact(
    key_params: dict[str, Any],
    alg: str
):
    *_, k2, s2 = create_compact_jws(key_params, alg)
    assert isinstance(s2, jose.models.Signature)
    assert str(s2.alg) == alg
    k2.verify(s2.signature, s2.alg.preprocess_payload(s2.payload), alg=s2.alg)