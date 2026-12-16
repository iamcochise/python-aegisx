from aegisx.ext.jwk.models import JSONWebKeySet


def test_raw_returns_k(jwks: JSONWebKeySet):
    k = jwks['A128GCM']
    assert bytes(k.root.private_key()) == k.raw() # type: ignore