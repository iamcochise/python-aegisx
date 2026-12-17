from typing import Awaitable
from typing import Literal
from typing import Protocol
from typing import overload


class IRandomGenerator(Protocol):

    @overload
    def token_bytes(self, n: int) -> bytes:
        ...

    @overload
    def token_bytes(self, n: int, sync: Literal[True]) -> bytes:
        ...

    @overload
    def token_bytes(self, n: int, sync: Literal[False]) -> Awaitable[bytes]:
        ...

    def token_bytes(
        self,
        n: int,
        sync: bool = True
    ) -> bytes | Awaitable[bytes]:
        ...