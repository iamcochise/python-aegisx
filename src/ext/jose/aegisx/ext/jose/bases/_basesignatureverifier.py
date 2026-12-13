import abc
from typing import overload
from typing import Awaitable
from typing import Literal
from typing import Union
from typing import TYPE_CHECKING

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import InvalidSignature
if TYPE_CHECKING:
    from aegisx.ext.jose.models import MultiSignature
    from aegisx.ext.jose.models import Signature


class BaseSignatureVerifier(metaclass=abc.ABCMeta):
    """The base class for all JSON Web Signature verifiers."""

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes
    ) -> tuple['MultiSignature', 'Signature']:
        ...

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        sync: Literal[True]
    ) -> tuple['MultiSignature', 'Signature']:
        ...

    @overload
    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        *,
        sync: Literal[False]
    ) -> Awaitable[tuple['MultiSignature', 'Signature']]:
        ...

    def verify(
        self,
        jws: 'MultiSignature',
        payload: bytes,
        sync: bool = False
    ) -> Union[tuple['MultiSignature', 'Signature'], Awaitable[tuple['MultiSignature', 'Signature']]]:
        """Verifies a list of :class:`Signature` objects for the given
        payload.
        """
        signatures = self._select_candidates(jws.signatures, payload)
        if not signatures:
            raise InvalidSignature("No signatures present to validate.")
        return (
            self.verify_sync(jws, signatures, payload)
            if sync else
            self.verify_async(jws, signatures, payload)
        )

    @abc.abstractmethod
    def algorithms(self) -> set[JSONWebAlgorithm]:
        """Return a :class:`set` of strings specifying the algorithms
        that this signature verifier accepts.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def verify_async(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes
    ) -> Awaitable[tuple['MultiSignature', 'Signature']]:
        """Synchronously verifies the signatures and returns the first
        verified signature.
        
        The list `signatures` is guaranteed to contain at least one
        :class:`Signature` instance.
        """
        raise NotImplementedError

    @abc.abstractmethod
    def verify_sync(
        self,
        jws: 'MultiSignature',
        signatures: list['Signature'],
        payload: bytes
    ) -> tuple['MultiSignature', 'Signature']:
        raise NotImplementedError

    def _select_candidates(
        self,
        signatures: list['Signature'],
        payload: bytes
    ) -> list['Signature']:
        """From the given list of :class:`Signature` instances `signatures`,
        select the objects that this signature verifier can possibly verify.
        """
        available = self.algorithms()
        return [x for x in signatures if x.alg in available]