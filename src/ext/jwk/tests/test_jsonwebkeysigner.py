from typing import Any

import pytest

from aegisx.bases import Algorithm
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKeySigner
from aegisx.ext.jwk.models import JSONWebKeySet



@pytest.mark.parametrize("kid", [
    'HS256',
    'ES256'
])
class TestJSONWebKeySigner:

    def get_signer(self, jwks: JSONWebKeySet, kid: str):
        return JSONWebKeySigner(jwks[kid])

    def test_sign(self, kid: str, jwks: JSONWebKeySet):
        signer = self.get_signer(jwks, kid)
        signer.sign(b'Hello world!')

    def test_signing_key(self, kid: str, jwks: JSONWebKeySet):
        signer = self.get_signer(jwks, kid)
        assert signer.signing_key() == jwks[kid]

    @pytest.mark.parametrize("alg", ['RS256', Algorithm()])
    def test_sign_requires_jsonwebalgorithm(self, kid: str, jwks: JSONWebKeySet, alg: Any):
        signer = self.get_signer(jwks, kid)
        with pytest.raises(TypeError, match='This signer supports JSONWebAlgorithm only.'):
            signer.sign(b'Hello world', alg=Algorithm())

    @pytest.mark.parametrize("alg", [
        JSONWebAlgorithm.get('ES384'), # Different curve
        JSONWebAlgorithm.get('ML-DSA-44'), # Different key type
    ])
    def test_incompatible_algorithm_raises_valueerror(
        self,
        kid: str,
        jwks: JSONWebKeySet,
        alg: JSONWebAlgorithm
    ):
        signer = self.get_signer(jwks, kid)
        with pytest.raises(ValueError, match=r'Algorithm\s[^\s]+\scan not be used with the configured key.'):
            signer.sign(b'Hello world!', alg=alg)

    def test_alg_is_required_if_key_has_no_alg(self, kid: str, jwks: JSONWebKeySet):
        k = jwks[kid].copy(alg=None)
        k.root.alg = None
        signer = JSONWebKeySigner(k)
        with pytest.raises(TypeError):
            signer.sign(b'Hello world!')

    @pytest.mark.asyncio
    async def test_sign_async(self, kid: str, jwks: JSONWebKeySet):
        signer = self.get_signer(jwks, kid)
        await signer.sign(b'Hello world!', sync=False)