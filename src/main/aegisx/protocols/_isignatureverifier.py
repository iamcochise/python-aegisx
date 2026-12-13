from typing import Awaitable
from typing import Protocol
from typing import Union
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aegisx.bases import Algorithm


class ISignatureVerifier(Protocol):

    def verify(
        self,
        signature: bytes,
        message: bytes,
        *,
        alg: Union['Algorithm', None] = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        ...