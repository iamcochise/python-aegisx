import pytest

from aegisx.core.crypto import Algorithm
from aegisx.ext.jose import JSONWebKey


@pytest.mark.parametrize("key", [
    JSONWebKey.generate(kty='EC', alg='ECDH-ES', crv='P-256'),
    JSONWebKey.generate(kty='EC', alg='ECDH-ES+A128KW', crv='P-256'),
])
@pytest.mark.parametrize("enc", [
    Algorithm.model_validate('A128GCM'),
    Algorithm.model_validate('A192GCM'),
    Algorithm.model_validate('A256GCM'),
    Algorithm.model_validate('A128CBC-HS256'),
    Algorithm.model_validate('A192CBC-HS384'),
    Algorithm.model_validate('A256CBC-HS512'),
])
def test_jwk_key_agreement(
    key: JSONWebKey,
    enc: Algorithm
):
    assert key.alg
    assert key.public
    shared1, epk = key.public.derive(alg=key.alg, enc=enc)
    shared2, _ = key.derive(alg=key.alg, enc=enc, epk=epk)
    assert shared1 == shared2