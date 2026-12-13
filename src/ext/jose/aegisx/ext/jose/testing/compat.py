from typing import Any

import pytest

from aegisx.ext import jose
from aegisx.ext.jose.protocols import ICompatibilityTester
from aegisx.ext.jwk import JSONWebKeySet
from aegisx.ext.jwk import JSONWebKeySigner
from aegisx.ext.jwt import JSONWebToken
from aegisx.ext.jwt import inspect


__all__: list[str] = [
    'test_sign_compact',
    'test_verify_compact',
]


@pytest.mark.parametrize("kid,alg", [
    ('RSA-2048', 'RS256'),
    ('RSA-2048', 'PS256'),
    ('RSA-4096', 'RS512'),
    ('RSA-4096', 'PS512'),
    ('P-256', 'ES256'),
    ('P-256K', 'ES256K'),
    ('P-384', 'ES384'),
    ('P-521', 'ES512'),
    ('Ed448', 'EdDSA'),
    ('Ed25519', 'EdDSA'),
    ('Ed448', 'Ed448'),
    ('Ed25519', 'Ed25519'),
    ('HS-32', 'HS256'),
    ('HS-48', 'HS384'),
    ('HS-64', 'HS512'),
    ('ML-DSA-44', 'ML-DSA-44'),
    ('ML-DSA-65', 'ML-DSA-65'),
    ('ML-DSA-87', 'ML-DSA-87'),
])
@pytest.mark.parametrize("payload,cls", [
    (b'Hello world!', str),
    ({'jti': '1'}, JSONWebToken)
])
def test_verify_compact(
    kid: str,
    alg: str,
    jwks: JSONWebKeySet,
    verifier: ICompatibilityTester,
    cls: type[Any],
    payload: Any
):
    if not verifier.supports_alg(alg):
        pytest.skip()
    signer = JSONWebKeySigner(jwks[kid])
    builder = jose.SignatureBuilder()\
        .compact()\
        .with_algorithm(alg)\
        .with_payload(payload)
    t = builder.build(signer=signer)
    p = signer.signing_key()
    if not p.is_symmetric():
        p = p.as_public()
    if cls != JSONWebToken:
        payload = verifier.verify(p, alg, t.decode(), decoder=cls)
        assert isinstance(payload, cls)
        assert payload == payload
    else:
        jwt = verifier.verify_jwt(p, alg, t.decode())
        assert jwt.jti == payload['jti']


@pytest.mark.parametrize("kid,alg", [
    ('RSA-2048', 'RS256'),
    ('RSA-2048', 'PS256'),
    ('RSA-4096', 'RS512'),
    ('RSA-4096', 'PS512'),
    ('P-256', 'ES256'),
    ('P-256K', 'ES256K'),
    ('P-384', 'ES384'),
    ('P-521', 'ES512'),
    ('Ed448', 'EdDSA'),
    ('Ed25519', 'EdDSA'),
    ('Ed448', 'Ed448'),
    ('Ed25519', 'Ed25519'),
    ('HS-32', 'HS256'),
    ('HS-48', 'HS384'),
    ('HS-64', 'HS512'),
    ('ML-DSA-44', 'ML-DSA-44'),
    ('ML-DSA-65', 'ML-DSA-65'),
    ('ML-DSA-87', 'ML-DSA-87'),
])
@pytest.mark.parametrize("payload,cls", [
    (b'Hello world!', str),
    ({'jti': '1'}, JSONWebToken)
])
def test_sign_compact(
    kid: str,
    alg: str,
    jwks: JSONWebKeySet,
    signer: ICompatibilityTester,
    cls: type[Any],
    payload: Any
):
    if not signer.supports_alg(alg):
        pytest.skip()
    token = signer.sign_compact(
        ek=jwks[kid],
        alg=alg,
        payload=payload
    )
    jws = jose.inspect(token)
    p = jwks[kid]
    if not p.is_symmetric():
        p = p.as_public()
    assert jws.payload
    algorithms = {alg}
    if alg == 'EdDSA':
        assert p.alg
        algorithms.add(str(p.alg))
    assert jose.verify(p, token, algorithms=algorithms) # type: ignore
    if cls == JSONWebToken:
        jwt = inspect(jws.payload)
        assert jwt.jti == payload['jti']
    else:
        assert payload == jws.payload