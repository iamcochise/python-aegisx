import io
import pathlib
from abc import ABC
from abc import abstractmethod
from collections.abc import Awaitable
from typing import Any
from typing import Literal
from typing import IO
from typing import overload

import anyio

from .algorithm import Algorithm


SignableType = bytes| pathlib.Path | IO[bytes]
AsyncSignableType = bytes | pathlib.Path | anyio.AsyncFile[bytes]


class Signer(ABC):
    """Abstract base class for backend-specific signature implementations."""
    _bufsize: int = 256

    @overload
    def sign(
        self,
        alg: Algorithm,
        data: SignableType
    ) -> bytes:
        ...

    @overload
    def sign(
        self,
        alg: Algorithm,
        data: anyio.AsyncFile[bytes]
    ) -> Awaitable[bytes]:
        ...

    @overload
    def sign(
        self,
        alg: Algorithm,
        data: SignableType,
        *,
        sync: Literal[True]
    ) -> bytes:
        ...

    @overload
    def sign(
        self,
        alg: Algorithm,
        data: AsyncSignableType,
        *,
        sync: Literal[False]
    ) -> Awaitable[bytes]:
        ...

    def sign(
        self,
        alg: Algorithm,
        data: Any,
        *,
        sync: bool = True
    ) -> bytes | Awaitable[bytes]:
        """Sign ``data`` using the specified ``alg`` and return the
        raw signature bytes.

        If ``data`` is a file-like object or :class:`pathlib.Path`, its
        contents are read (and hashed where required by ``alg``). When
        ``data`` is an :class:`anyio.AsyncFile`, execution is always
        asynchronous regardless of ``sync``.
        """
        if not alg.can_sign():
            raise ValueError(f"Algorithm not useable for digital signatues: {alg}")
        if isinstance(data, anyio.AsyncFile) and sync\
        or isinstance(data, io.IOBase) and not sync:
            raise TypeError(f"Cannot mix async and sync types.")
        return (
            self._sign_sync(alg, data) # type: ignore
            if sync else
            self._sign_async(alg, data) # type: ignore
        )

    def _sign_sync(
        self,
        alg: Algorithm,
        data: SignableType
    ):
        if not isinstance(data, bytes):
            must_close = False
            try:
                if isinstance(data, pathlib.Path):
                    if not data.exists() or not data.is_file():
                        raise ValueError(f"No such file: {data}")
                    data = open(data, 'rb')
                    must_close = True
                buf = data.read(self._bufsize)
                h = alg.get_hasher()
                while buf:
                    h.update(buf)
                    buf = data.read(self._bufsize)
            finally:
                if must_close:
                    assert isinstance(data, io.IOBase)
                    data.close()
            data = h.finalize()
        assert isinstance(data, bytes)
        return self.sign_sync(alg, data)

    async def _sign_async(
        self,
        alg: Algorithm,
        data: AsyncSignableType
    ):
        if not isinstance(data, bytes):
            must_close = False
            try:
                if isinstance(data, pathlib.Path):
                    if not data.exists() or not data.is_file():
                        raise ValueError(f"No such file: {data}")
                    data = await anyio.open_file(data, 'rb')
                    must_close = True
                buf = await data.read(self._bufsize)
                h = alg.get_hasher()
                while buf:
                    h.update(buf)
                    buf = await data.read(self._bufsize)
            finally:
                if must_close:
                    assert isinstance(data, anyio.AsyncFile)
                    await data.aclose()
            data = h.finalize()
        assert isinstance(data, bytes)
        return self.sign_async(alg, data)

    @abstractmethod
    def sign_sync(
        self,
        alg: Algorithm,
        data: bytes
    ) -> bytes:
        """Synchronously sign ``data`` using ``alg`` and return the
        raw signature bytes.
        """
        raise NotImplementedError

    @abstractmethod
    def sign_async(
        self,
        alg: Algorithm,
        data: bytes
    ) -> Awaitable[bytes]:
        """Asynchronously sign ``data`` using ``alg`` and return the
        raw signature bytes.
        """
        raise NotImplementedError