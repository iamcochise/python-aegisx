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
M = TypeVar('M', default=bytes)
A = TypeVar('A', contravariant=True, default='Algorithm', bound='Algorithm')


class ISigner(Protocol[T, M, A]):

    def signing_key(self) -> T:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None]) -> M:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None], sync: Literal[True]) -> M:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None], sync: Literal[False]) -> Awaitable[M]:
        ...

    def sign(
        self,
        message: M,
        *,
        alg: Union[A, None] = None,
        sync: bool | None = None
    ) -> M | Awaitable[M]:
        ...