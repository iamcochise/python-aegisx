from aegisx.types import SymmetricSigningKey
from aegisx.ext.jwk.models import JSONWebKeySet


def test_symmetric_key_is_not_public(jwks: JSONWebKeySet):
    k = jwks['HS-32']
    assert not k.is_public()


def test_raw_returns_k(jwks: JSONWebKeySet):
    k = jwks['HS-32']
    assert bytes(k.root.private_key()) == k.raw() # type: ignore


def test_impl(jwks: JSONWebKeySet):
    k = jwks['HS-32']
    assert isinstance(k.root.private_key(), SymmetricSigningKey)
    assert isinstance(k.root.public_key(), SymmetricSigningKey)
    assert k.root.private_key() == k.root.public_key()