from typing import overload
from typing import Awaitable
from typing import Literal
from typing import TYPE_CHECKING

from aegisx.bases.algorithm import Algorithm
from aegisx.protocols import ISignatureVerifier
if TYPE_CHECKING:
    from .models import JSONWebKey


class JSONWebKeyVerifier(ISignatureVerifier):

    def __init__(self, k: 'JSONWebKey') -> None:
        self.jwk = k

    @overload
    def verify(self, signature: bytes, message: bytes) -> bytes:
        ...

    @overload
    def verify(self, signature: bytes, message: bytes, *, sync: Literal[False]) -> bytes:
        ...

    def verify(
        self,
        signature: bytes,
        message: bytes,
        *,
        alg: Algorithm | None = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        ...