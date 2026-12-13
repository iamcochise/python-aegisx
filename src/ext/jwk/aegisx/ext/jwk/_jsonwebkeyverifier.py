from typing import Awaitable
from typing import TYPE_CHECKING

from aegisx.bases.algorithm import Algorithm
from aegisx.protocols import ISignatureVerifier
from aegisx.ext.jwa import JSONWebAlgorithm
if TYPE_CHECKING:
    from .models import JSONWebKey


class JSONWebKeyVerifier(ISignatureVerifier):

    def __init__(self, k: 'JSONWebKey') -> None:
        self.jwk = k

    def verify(
        self,
        signature: bytes,
        message: bytes,
        *,
        alg: Algorithm | None = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        if (alg := alg or self.jwk.alg) is None:
            raise TypeError('The "alg" parameter can not be None.')
        if not isinstance(alg, JSONWebAlgorithm):
            raise TypeError("This verifier supports JSONWebAlgorithm only.")
        if not alg.is_compatible(self.jwk):
            raise ValueError(
                f'Algorithm {alg} can not be used with the configured key.'
            )
        return (
            self._verify(signature, message, alg)
            if sync is not False else
            self._verify_sync(signature, message, alg)
        )

    def _verify_sync(self, signature: bytes, message: bytes, alg: JSONWebAlgorithm) -> bytes:
        return self.jwk.sign(message, alg=alg)

    async def _verify(self, signature: bytes, message: bytes, alg: JSONWebAlgorithm) -> bytes:
        return self._verify_sync(signature, message, alg=alg)