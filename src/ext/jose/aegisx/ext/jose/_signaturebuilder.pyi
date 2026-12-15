from typing import overload
from typing import Any
from typing import Awaitable
from typing import Generic
from typing import Literal
from typing import Self
from typing import TypeVar

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken
from .models import MultiSignature
from .types import JWSHeaderParameters


JWSFormat = Literal['compact', 'flattened', 'general']

JWSFormatT = TypeVar('JWSFormatT', default=bytes, bound=bytes)


class SignatureBuilder(Generic[JWSFormatT]):

    @overload
    def build(self, signer: ISigner) -> JWSFormatT:
        ...

    @overload
    def build(self, signer: ISigner, *, sync: Literal[True]) -> JWSFormatT:
        ...

    @overload
    def build(self, signer: ISigner, *, sync: Literal[False]) -> Awaitable[JWSFormatT]:
        ...

    def compact(self) -> 'SignatureBuilder[bytes]': ...
    def detach(self) -> Self: ...
    def disable_b64_encoding(self) -> Self: ...
    def flattened(self) -> Self: ...
    def general(self) -> Self: ...
    def jws(self) -> MultiSignature: ...
    def unencoded(self) -> Self: ...

    def using(
        self,
        key: JSONWebKey | dict[str, Any] | str,
        *,
        alg: str | JSONWebAlgorithm | None = None
    ) -> Self:
        ...

    def with_algorithm(
        self,
        alg: str | JSONWebAlgorithm | None
    ) -> Self:
        ...

    def with_payload(
        self,
        payload: bytes | JSONWebToken | dict[str, Any] | None,
        media_type: str | None = None
    ) -> Self:
        ...

    def with_serialization(
        self,
        format: Literal['compact', 'flattened', 'general']
    ) -> Self:
        ...

    def with_signer(
        self,
        signer: ISigner
    ) -> Self:
        ...

    def with_unprotected(
        self,
        header: JWSHeaderParameters | None
    ) -> Self:
        ...