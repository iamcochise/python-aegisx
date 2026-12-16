from typing import Awaitable
from typing import TYPE_CHECKING

from aegisx.bases.algorithm import Algorithm
from aegisx.ext.jwa import JSONWebAlgorithm
if TYPE_CHECKING:
    from .models import JSONWebKey


__all__: list[str] = ['JSONWebKeySigner']


class JSONWebKeySigner:

    def __init__(self, k: 'JSONWebKey') -> None:
        self.jwk = k

    def signing_key(self) -> 'JSONWebKey':
        return self.jwk

    def sign(
        self,
        message: bytes,
        *,
        alg: Algorithm | None = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        if (alg := alg or self.jwk.alg) is None:
            raise TypeError('The "alg" parameter can not be None.')
        if not isinstance(alg, JSONWebAlgorithm):
            raise TypeError("This signer supports JSONWebAlgorithm only.")
        if not alg.is_compatible(self.jwk):
            raise ValueError(
                f'Algorithm {alg} can not be used with the configured key.'
            )
        return (
            self._sign_sync(message, alg)
            if sync is not False else
            self._sign(message, alg)
        )

    def _sign_sync(self, message: bytes, alg: JSONWebAlgorithm) -> bytes:
        return self.jwk.sign(message, alg=alg)

    async def _sign(self, message: bytes, alg: JSONWebAlgorithm) -> bytes:
        return self._sign_sync(message, alg=alg)