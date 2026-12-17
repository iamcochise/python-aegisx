from typing import overload
from typing import Awaitable
from typing import Generic
from typing import Literal
from typing import TypeVar

from aegisx.protocols import ICryptoKey
from aegisx.protocols import IRandomGenerator
from .algorithm import Algorithm


A = TypeVar('A', default=Algorithm)
K = TypeVar('K', default=ICryptoKey)
R = TypeVar('R', default=bytes)


class CryptographyBackend(Generic[K, A , R]):
    random: IRandomGenerator

    @overload
    def decrypt(self, k: K, c: R) -> bytes:
        ...

    @overload
    def decrypt(self, k: K, c: R, *, sync: Literal[True]) -> bytes:
        ...

    @overload
    def decrypt(self, k: K, c: R, *, sync: Literal[False]) -> bytes:
        ...

    def decrypt(
        self,
        k: K,
        c: R,
        *,
        sync: bool = True
    ) -> bytes | Awaitable[bytes]:
        return (
            self.decrypt_sync(k, c)
            if sync else
            self.decrypt_async(k, c)
        )

    def _decrypt_sync(self, k: K, c: R):
        return self.decrypt_sync(k, c)

    def decrypt_sync(self, k: K, c: R) -> bytes:
        raise NotImplementedError

    async def _decrypt_async(self, k: K, c: R):
        return await self.decrypt_async(k, c)

    async def decrypt_async(self, k: K, c: R) -> bytes:
        raise NotImplementedError

    @overload
    def encrypt(self, k: K, pt: bytes, *, alg: A, aad: bytes = ...) -> R:
        ...

    @overload
    def encrypt(self, k: K, pt: bytes, *, alg: A, aad: bytes = ..., sync: Literal[True]) -> R:
        ...

    @overload
    def encrypt(self, k: K, pt: bytes, *, alg: A, aad: bytes = ..., sync: Literal[False]) -> Awaitable[R]:
        ...

    def encrypt(
        self,
        k: K,
        pt: bytes,
        *,
        alg: A,
        aad: bytes | None = None,
        sync: bool = True
    ) -> R | Awaitable[R]:
        return (
            self._encrypt_sync(k, pt, alg, aad)
            if sync is not False else
            self._encrypt_async(k, pt, alg, aad)
        )

    def _encrypt_sync(
        self,
        k: K,
        pt: bytes,
        alg: A,
        aad: bytes | None
    ) -> R:
        return self.encrypt_sync(k, pt, alg, aad)

    def encrypt_sync(
        self,
        k: K,
        pt: bytes,
        alg: A,
        aad: bytes | None
    ) -> R:
        raise NotImplementedError

    async def _encrypt_async(
        self,
        k: K,
        pt: bytes,
        alg: A,
        aad: bytes | None
    ) -> R:
        return await self.encrypt_async(k, pt, alg, aad)

    async def encrypt_async(
        self,
        k: K,
        pt: bytes,
        alg: A,
        aad: bytes | None
    ) -> R:
        raise NotImplementedError

    @overload
    def sign(self, k: K, message: bytes, *, alg: A) -> bytes:
        ...

    @overload
    def sign(self, k: K, message: bytes, *, alg: A, sync: Literal[True]) -> bytes:
        ...

    @overload
    def sign(self, k: K, message: bytes, *, alg: A, sync: Literal[False]) -> Awaitable[bytes]:
        ...

    def epk(self, k: K, alg: A) -> K:
        """Generate an asymmetric ephemeral keypair for use with a key agreement
        algorithm.
        """
        raise NotImplementedError

    def sign(
        self,
        k: K,
        message: bytes,
        *,
        alg: A,
        sync: bool = True
    ) -> bytes | Awaitable[bytes]:
        return (
            self._sign_sync(k, message, alg)
            if sync is not False else
            self._sign_async(k, message, alg)
        )

    def _sign_sync(self, k: K, message: bytes, alg: A) -> bytes:
        return self.sign_sync(k, message, alg)

    def sign_sync(self, k: K, message: bytes, alg: A) -> bytes:
        raise NotImplementedError

    async def _sign_async(self, k: K, message: bytes, alg: A) -> bytes:
        return await self.sign_async(k, message, alg)

    async def sign_async(self, k: K, message: bytes, alg: A) -> bytes:
        raise NotImplementedError

    @overload
    def verify(self, k: K, signature: bytes, message: bytes, *, alg: A) -> bool:
        ...

    @overload
    def verify(self, k: K, signature: bytes, message: bytes, *, alg: A, sync: Literal[True]) -> bool:
        ...

    @overload
    def verify(self, k: K, signature: bytes, message: bytes, *, alg: A, sync: Literal[False]) -> Awaitable[bool]:
        ...

    def verify(
        self,
        k: K,
        signature: bytes,
        message: bytes,
        *,
        alg: A,
        sync: bool = True
    ) -> bool | Awaitable[bool]:
        return (
            self._verify_sync(k, signature, message, alg)
            if sync is not False else
            self._verify_async(k, signature, message, alg)
        )

    def _verify_sync(self, k: K, signature: bytes, message: bytes, alg: A) -> bool:
        return self.verify_sync(k, signature, message, alg)

    def verify_sync(self, k: K, signature: bytes, message: bytes, alg: A) -> bool:
        raise NotImplementedError

    async def _verify_async(self, k: K, signature: bytes, message: bytes, alg: A) -> bool:
        return await self.verify_async(k, signature, message, alg)

    async def verify_async(self, k: K, signature: bytes, message: bytes, alg: A) -> bool:
        raise NotImplementedError