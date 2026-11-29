from typing import Awaitable
from typing import Literal
from typing import overload


class BaseRandomGenerator:

    @overload
    def token_bytes(self, n: int, sync: Literal[True]) -> bytes:
        ...

    @overload
    def token_bytes(self, n: int, sync: Literal[False] = False) -> Awaitable[bytes]:
        ...