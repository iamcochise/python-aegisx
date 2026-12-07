import pytest

from aegisx.ext.jwk import JSONWebKeySet
from aegisx.ext.jwk import JSONWebKey


class TestJSONWebKeySetInterface:

    def test_initialize_empty(self):
        JSONWebKeySet()

    def test_initialize_with_key(self, k: JSONWebKey):
        jwks = JSONWebKeySet(keys=[k])
        assert k in jwks
        assert len(jwks) == 1

    def test_initialize_without_kid(self, k: JSONWebKey):
        k = k.copy(kid=None)
        assert k.kid is None
        jwks = JSONWebKeySet(keys=[k])
        assert k in jwks

    def test_add_key_to_set(self, k: JSONWebKey):
        assert k.kid
        jwks = JSONWebKeySet()
        jwks.add(k)
        assert k in jwks

    def test_add_key_to_set_existing_kid(self, k: JSONWebKey):
        jwks = JSONWebKeySet(keys=[k])
        jwks.add(k)
        assert len(jwks) == 1

    def test_add_key_to_set_existing_thumbprint(self, k: JSONWebKey):
        jwks = JSONWebKeySet(keys=[k])
        k = k.copy(kid=None)
        assert k.kid is None
        jwks.add(k)
        assert len(jwks) == 1

    def test_contains_with_non_jwk(self):
        jwks = JSONWebKeySet()
        assert not (1 in jwks)

    def test_getitem_existing(self, k: JSONWebKey):
        assert k.kid is not None
        jwks = JSONWebKeySet(keys=[k])
        assert jwks[k.kid] == k

    def test_getitem_nonexisting(self, k: JSONWebKey):
        assert k.kid is not None
        jwks = JSONWebKeySet(keys=[k])
        with pytest.raises(KeyError):
            jwks['foo']