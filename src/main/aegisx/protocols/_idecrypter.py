from typing import overload
from typing import Awaitable
from typing import Literal
from typing import Protocol

from aegisx.types import EncryptionResult
from ._ialgorithm import IAlgorithm


class IDecrypter(Protocol):

    @overload
    def decrypt(
        self,
        ct: EncryptionResult,
        *,
        alg: IAlgorithm | None = None
    ) -> bytes:
        ...

    @overload
    def decrypt(
        self,
        ct: EncryptionResult,
        *,
        sync: Literal[False],
        alg: IAlgorithm | None = None
    ) -> Awaitable[bytes]:
        ...

    def decrypt(
        self,
        ct: EncryptionResult,
        alg: IAlgorithm | None = None,
        sync: bool = False
    ) -> bytes | Awaitable[bytes]:
        ...