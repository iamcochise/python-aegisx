import pytest

from aegisx.bases import CryptographyBackend
from aegisx.ext import jwk
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKeyBackend
from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext.jwk.testing import CONTENT_ENCRYPTION_ALGORITHMS
from aegisx.ext.jwk.testing import DIRECT_KEY_AGREEMENT_ALGORITHMS
from aegisx.ext.jwk.testing import KEY_AGREEMENT_ALGORITHMS
from aegisx.ext.jwk.testing import KEY_WRAPPING_ALGORITHMS
from aegisx.ext.jwk.testing import SIGNING_ALGORITHMS
from aegisx.ext.jwk.testing import SUPPORTED_CURVES


@pytest.fixture
def backend():
    return JSONWebKeyBackend()


@pytest.mark.parametrize("alg", SIGNING_ALGORITHMS)
def test_sign_and_verify(alg: str, jwks: JSONWebKeySet, backend: CryptographyBackend):
    k = jwks[alg]
    p = b'Hello world!'

    assert k.alg
    assert isinstance(k.backend, type(backend))
    s = k.sign(p, alg=k.alg)
    if not k.is_symmetric():
        k = k.as_public()
        assert isinstance(k.backend, type(backend))

    assert k.alg
    assert k.verify(s, p, alg=k.alg)


@pytest.mark.parametrize("alg", CONTENT_ENCRYPTION_ALGORITHMS)
def test_encrypt_and_decrypt_with_cek(alg: str, jwks: JSONWebKeySet, backend: CryptographyBackend):
    k = jwks[alg]
    pt = b'Hello world!'

    assert k.alg
    assert isinstance(k.backend, type(backend))
    c = backend.encrypt(k, pt, alg=k.alg)
    pt = backend.decrypt(k, c)


@pytest.mark.parametrize("alg", KEY_WRAPPING_ALGORITHMS)
def test_wrap_and_unwrap(alg: str, jwks: JSONWebKeySet):
    k = p = jwks[alg]
    if not k.is_symmetric():
        p = k.as_public()
    cek = b'1234567890ABCDEF'
    c = p.wrap(cek)
    assert k.unwrap(c) == cek


@pytest.mark.parametrize("alg", KEY_AGREEMENT_ALGORITHMS)
@pytest.mark.parametrize("crv", SUPPORTED_CURVES + ['X448', 'X25519'])
def test_wrap_unwrap_with_key_agreement(alg: str, crv: str):
    k = jwk.ec(crv=crv, alg=alg)
    p = k.as_public()
    cek = b'1234567890ABCDEF'
    c = p.wrap(cek)
    assert k.unwrap(c) == cek


@pytest.mark.parametrize("alg", DIRECT_KEY_AGREEMENT_ALGORITHMS)
@pytest.mark.parametrize("enc", CONTENT_ENCRYPTION_ALGORITHMS)
@pytest.mark.parametrize("crv", SUPPORTED_CURVES + ['X448', 'X25519'])
def test_direct_key_agreement(alg: str, crv: str, enc: str, backend: JSONWebKeyBackend):
    k = jwk.ec(crv=crv, alg=alg)
    p = k.as_public()
    e = k.generate()

    cek1 = backend.derive(
        k=p,
        alg=JSONWebAlgorithm.get(alg), # type: ignore
        enc=JSONWebAlgorithm.get(enc),
        epk=e
    )
    print(cek1.raw().hex())

    cek2 = backend.derive(
        k=k,
        alg=JSONWebAlgorithm.get(alg), # type: ignore
        enc=JSONWebAlgorithm.get(enc),
        epk=e.as_public()
    )
    assert cek1 == cek2