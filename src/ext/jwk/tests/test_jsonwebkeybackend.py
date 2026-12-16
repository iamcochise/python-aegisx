import pytest

from aegisx.bases import CryptographyBackend
from aegisx.ext.jwk import JSONWebKeyBackend
from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext.jwk.testing import CONTENT_ENCRYPTION_ALGORITHMS
from aegisx.ext.jwk.testing import KEY_WRAPPING_ALGORITHMS
from aegisx.ext.jwk.testing import SIGNING_ALGORITHMS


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
    p.wrap(b'hello world')