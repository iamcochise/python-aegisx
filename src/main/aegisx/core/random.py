import secrets

from aegisx.bases import BaseRandomGenerator


__all__: list[str] = ['RandomGenerator']


class RandomGenerator(BaseRandomGenerator):
    """Provides an interface to generate random bits."""

    def generate_bytes_sync(self, n: int) -> bytes:
        return secrets.token_bytes(n)

    async def generate_bytes(self, n: int) -> bytes:
        return self.generate_bytes_sync(n)