from typing import Any

import pytest
from jwcrypto.jwk import JWK

from aegisx.ext import jwk


@pytest.mark.parametrize("params", [
    ({'kty': 'oct', 'size': 32}),
    ({'kty': 'RSA', 'public_exponent': 65537, 'size': 2048}),
    ({'kty': 'EC', 'crv': 'P-256'}),
    ({'kty': 'EC', 'crv': 'P-384'}),
    ({'kty': 'EC', 'crv': 'P-521'}),
    ({'kty': 'EC', 'crv': 'P-256K'}),
    ({'kty': 'OKP', 'crv': 'Ed448'}),
    ({'kty': 'OKP', 'crv': 'Ed25519'}),
    ({'kty': 'OKP', 'crv': 'X448'}),
    ({'kty': 'OKP', 'crv': 'X25519'}),
    ({'kty': 'AKP', 'alg': 'ML-DSA-44'}),
    ({'kty': 'AKP', 'alg': 'ML-DSA-65'}),
    ({'kty': 'AKP', 'alg': 'ML-DSA-87'}),
])
def test_parse_key(params: dict[str, Any]):
    k1 = JWK.generate(**params) # type: ignore
    print(params)
    print(k1.export())
    k2 = jwk.models.JSONWebKey.model_validate_json(k1.export())
    d1 = k1.export(as_dict=True)
    d2 = k2.model_dump(mode='json', by_alias=True)
    for claim, value in d1.items():
        assert d2[claim] == value