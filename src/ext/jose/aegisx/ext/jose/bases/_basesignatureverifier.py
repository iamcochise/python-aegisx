import abc
from typing import overload
from typing import Awaitable
from typing import Literal
from typing import Union
from typing import TYPE_CHECKING

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jose.types import InvalidSignature
if TYPE_CHECKING:
    from aegisx.ext.jose.models import JOSEValidationPolicy
    from aegisx.ext.jose.models import MultiSignature
    from aegisx.ext.jose.models import Signature


class BaseSignatureVerifier(metaclass=abc.ABCMeta):
    """The base class for all JSON Web Signature verifiers."""
    __module__: str = 'aegisx.ext.jose'

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        policy: 'JOSEValidationPolicy'
    ) -> tuple['MultiSignature', tuple[tuple['Signature', JSONWebKey], ...]]:
        ...

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        policy: 'JOSEValidationPolicy',
        sync: Literal[True]
    ) -> tuple['MultiSignature', tuple[tuple['Signature', JSONWebKey], ...]]:
        ...

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        policy: 'JOSEValidationPolicy',
        sync: Literal[False]
    ) -> Awaitable[tuple['MultiSignature', tuple[tuple['Signature', JSONWebKey], ...]]]:
        ...

    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        policy: 'JOSEValidationPolicy',
        sync: bool = False
    ) -> Union[
            tuple['MultiSignature', tuple[tuple['Signature', JSONWebKey], ...]],
            Awaitable[tuple['MultiSignature', tuple[tuple['Signature', JSONWebKey], ...]]]
        ]:
        """Verifies a list of :class:`Signature` objects for the given
        payload.
        """
        signatures = self._select_candidates(jws.signatures, payload, policy)
        if not signatures:
            raise InvalidSignature("No signatures present to validate.")
        return (
            self._verify_sync(jws, signatures, payload, policy)
            if sync else
            self._verify_async(jws, signatures, payload, policy)
        )

    @abc.abstractmethod
    def algorithms(self) -> set[JSONWebAlgorithm]:
        """Return a :class:`set` of strings specifying the algorithms
        that this signature verifier accepts.
        """
        raise NotImplementedError

    def _check_verified(
        self,
        verified: tuple[tuple['Signature', JSONWebKey], ...],
        policy: 'JOSEValidationPolicy'
    ):
        if not verified:
            # The JWS did not have any valid signature.
            raise InvalidSignature("None of the signatures could be verified.")
        seen: set[str] = set()
        for _, k in verified:
            if k.thumbprint() in seen:
                raise NotImplementedError
            seen.add(k.thumbprint())
        if (l := len(verified)) < policy.min_signatures:
            raise InvalidSignature(f'Not enough signatures were valid: {l}')
        return verified

    def _verify_sync(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes,
        policy: 'JOSEValidationPolicy'
    ):
        verified = self._check_verified(self.verify_sync(jws, signatures, payload), policy)
        return jws, verified

    async def _verify_async(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes,
        policy: 'JOSEValidationPolicy'
    ):
        verified = self._check_verified(await self.verify_async(jws, signatures, payload), policy)
        return jws, verified

    @abc.abstractmethod
    def verify_async(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes
    ) -> Awaitable[tuple[tuple['Signature', JSONWebKey], ...]]:
        """Synchronously verifies the signatures and returns a sequence of tuples 
        holding a :class:`Signature` instance and the :class:`JSONWebKey` that
        verified it.
        
        If an empty sequence is returned, this indicates that no signature
        could be verified.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def verify_sync(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes
    ) -> tuple[tuple['Signature', JSONWebKey], ...]:
        raise NotImplementedError

    def _select_candidates(
        self,
        signatures: list['Signature'],
        payload: bytes,
        policy: 'JOSEValidationPolicy'
    ) -> list['Signature']:
        """From the given list of :class:`Signature` instances `signatures`,
        select the objects that this signature verifier can possibly verify.
        """
        available = policy.filter_algorithms('verify', self.algorithms())
        return [x for x in signatures if x.alg in available]