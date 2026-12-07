from typing import overload
from typing import Awaitable
from typing import Literal
from typing import Union
from typing import TYPE_CHECKING

from aegisx.bases.algorithm import Algorithm
if TYPE_CHECKING:
    from .models import JSONWebKey


class JSONWebKeySigner:

    def __init__(self, k: 'JSONWebKey') -> None:
        self.jwk = k

    def signing_key(self) -> 'JSONWebKey':
        ...

    @overload
    def sign(self, message: bytes) -> bytes:
        ...

    @overload
    def sign(self, message: bytes, *, sync: Literal[False]) -> Awaitable[bytes]:
        ...

    @overload
    def sign(self, message: bytes, *, alg: Union['Algorithm', None]) -> bytes:
        ...

    @overload
    def sign(self, message: bytes, *, alg: Union['Algorithm', None], sync: Literal[False]) -> Awaitable[bytes]:
        ...

    def sign(
        self,
        message: bytes,
        *,
        alg: Algorithm | None = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        ...