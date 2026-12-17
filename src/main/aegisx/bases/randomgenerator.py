from typing import overload
from typing import Awaitable
from typing import Literal


class BaseRandomGenerator:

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
        """Returns a bytes object of the specified length."""
        return self.generate_bytes_sync(n) if sync\
            else self.generate_bytes(n)

    def generate_bytes_sync(self, n: int) -> bytes:
        raise NotImplementedError

    async def generate_bytes(self, n: int) -> bytes:
        raise NotImplementedError