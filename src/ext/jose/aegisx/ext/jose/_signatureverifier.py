from typing import Iterable

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwk import JSONWebKeySet
from .bases import BaseSignatureVerifier
from .models import MultiSignature
from .models import Signature


class SignatureVerifier(BaseSignatureVerifier):
    """A :class:`BaseSignatureVerifier` implementation that takes a
    :class:`~aegisx.ext.jwk.JSONWebKey` or :class:`~aegisx.ext.JSONWebKeySet`
    to verify a JSON Web Signature.
    """
    __module__ = 'aegisx.ext.jose'

    def __init__(
        self,
        jwks: JSONWebKeySet | JSONWebKey | Iterable[JSONWebKey],
        *,
        algorithms: set[JSONWebAlgorithm | str]
    ) -> None:
        if not isinstance(jwks, JSONWebKeySet):
            jwks = JSONWebKeySet(keys=[jwks] if isinstance(jwks, JSONWebKey) else list(jwks))
        self._jwks = jwks
        self._algorithms = self._jwks.algorithms('sig') & {
            alg if isinstance(alg, JSONWebAlgorithm) else JSONWebAlgorithm.get(alg)
            for alg in algorithms
        }
        if not self._algorithms:
            raise ValueError(
                'No algorithms are available with the given JSONWebKeySet '
                f'and {str.join(", ", map(str, self._algorithms))}'
            )

    def algorithms(self) -> set[JSONWebAlgorithm]:
        return self._algorithms

    def verify_sync(
        self,
        jws: MultiSignature,
        signatures: list[Signature],
        payload: bytes
    ) -> tuple[tuple[Signature, JSONWebKey], ...]:
        verified: list[tuple[Signature, JSONWebKey]] = []
        for sig in signatures:
            assert sig.alg in self._algorithms
            m = sig.signing_input(payload, verify=True)
            if not (keys := self._jwks.select(header=sig.header)):
                continue
            for p in keys:
                #if not p.verify(sig.signature, m, alg=sig.alg):
                if not sig.verify(p, m): # type: ignore
                    continue
                verified.append((sig, p))
                break
            if verified:
                break
        return tuple(verified)

    async def verify_async(
        self,
        jws: MultiSignature,
        signatures: list[Signature],
        payload: bytes,
    ):
        return self.verify_sync(jws, signatures, payload)