from typing import cast
from typing import overload
from typing import Any
from typing import Awaitable
from typing import Generic
from typing import Literal
from typing import TypeVar
from typing import Union
from typing import TYPE_CHECKING

from aegisx.protocols import ICryptoKey
if TYPE_CHECKING:
    from aegisx.bases import Algorithm


K = TypeVar('K', covariant=True, bound=ICryptoKey)  # noqa: PLC0105
M = TypeVar('M', default=bytes)
A = TypeVar('A', default='Algorithm', bound='Algorithm')
S = TypeVar('S', default=bytes)
R = TypeVar('R', default=M)


class Signer(Generic[K, M, A, S, R]):

    def __init__(self, k: K):
        if k.is_symmetric(): # pragma: no cover
            raise ValueError(f'{type(self).__name__} requires an asymmetric key.')
        if not k.is_private(): # pragma: no cover
            raise ValueError(f'{type(self).__name__} requires a private key.')
        self.k = k

    def signing_key(self) -> K:
        raise  NotImplementedError

    @overload
    def sign(self, message: M) -> R:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None] = ...) -> R:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None] = ..., sync: Literal[True]) -> R:
        ...

    @overload
    def sign(self, message: M, *, alg: Union[A, None] = ..., sync: Literal[False]) -> Awaitable[R]:
        ...

    def sign(
        self,
        message: M,
        *,
        alg: Union[A, None] = None,
        sync: bool | None = None
    ) -> R | Awaitable[R]:
        alg = self.validate_algorithm(message, alg)
        return self._sign(message, self.signing_input(message, alg), alg, sync)

    def _sign(
        self,
        message: Any,
        signing_input: Any,
        alg: Any,
        sync: bool | None
    ) -> Any:
        return (
            self._sign_sync(message, signing_input, alg)
            if sync is not False else
            self._sign_async(message, signing_input, alg)
        )

    async def _sign_async(self, message: M, signing_input: S, alg: A) -> R:
        return self.postprocess_signature(
            message=message,
            signing_input=signing_input,
            signature=await self.sign_async(
                message=message,
                signing_input=self.preprocess_signing_input(message, signing_input, alg),
                alg=alg
            ),
            alg=alg
        )

    def _sign_sync(self, message: M, signing_input: S, alg: A) -> R:
        return self.postprocess_signature(
            message=message,
            signing_input=signing_input,
            signature=self.sign_sync(
                message=message,
                signing_input=self.preprocess_signing_input(message, signing_input, alg),
                alg=alg
            ),
            alg=alg
        )

    async def sign_async(
        self,
        message: M,
        signing_input: bytes,
        alg: A
    ) -> bytes:
        return self.sign_sync(message, signing_input, alg)

    def postprocess_signature(
        self,
        message: M,
        signing_input: S,
        signature: bytes,
        alg: A
    ) -> R:
        return cast(R, signature)

    def preprocess_signing_input(
        self,
        message: M,
        signing_input: S,
        alg: A
    ) -> bytes:
        """Preprocesses the signing input prior to signing."""
        return cast(bytes, signing_input)

    def sign_sync(self, message: M, signing_input: bytes, alg: A) -> bytes:
        return self.k.sign(signing_input, alg=alg)

    def signing_input(self, message: M, alg: A) -> S:
        return cast(S, message)

    def validate_algorithm(self, message: M, alg: A | None) -> A:
        if alg is None:
            raise TypeError("Specify the algorithm using the `alg` parameter.")
        return alg