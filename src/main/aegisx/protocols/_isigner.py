from typing import overload
from typing import Any
from typing import Awaitable
from typing import Literal
from typing import Protocol
from typing import TypeVar
from typing import Union
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from aegisx.bases import Algorithm

T = TypeVar('T', covariant=True, default=Any)  # noqa: PLC0105


class ISigner(Protocol[T]):

    def signing_key(self) -> T:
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
        alg: Union['Algorithm', None] = None,
        sync: bool | None = None
    ) -> bytes | Awaitable[bytes]:
        ...