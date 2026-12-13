from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwk import JSONWebKeySet
from aegisx.ext.jwk import InvalidSignature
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
        jwks: JSONWebKeySet | JSONWebKey,
        *,
        algorithms: set[JSONWebAlgorithm]
    ) -> None:
        if not isinstance(jwks, JSONWebKeySet):
            jwks = JSONWebKeySet(keys=[jwks])
        self._jwks = jwks
        self._algorithms = self._jwks.algorithms('sig') & algorithms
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
    ) -> tuple[MultiSignature, Signature]:
        result: Signature | None = None
        for sig in signatures:
            assert sig.alg in self._algorithms
            m = sig.signing_input(payload, verify=True)
            if not (keys := self._jwks.select(header=sig.header)):
                continue
            verified = False
            for p in keys:
                #if not p.verify(sig.signature, m, alg=sig.alg):
                if not sig.verify(p, m): # type: ignore
                    continue
                verified = True
                result = sig
                break
            if verified:
                break
        else:
            raise InvalidSignature(
                'None of the signatures could be verified with the given keys.'
            )
        assert verified
        assert result is not None
        return jws, result

    async def verify_async(
        self,
        jws: MultiSignature,
        signatures: list[Signature],
        payload: bytes
    ) -> tuple[MultiSignature, Signature]:
        return self.verify_sync(jws, signatures, payload)