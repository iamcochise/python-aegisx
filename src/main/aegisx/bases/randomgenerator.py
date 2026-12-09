from typing import Awaitable


class BaseRandomGenerator:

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