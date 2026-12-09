from typing import overload
from typing import Any
from typing import Awaitable
from typing import Literal
from typing import Self

from aegisx.protocols import ISigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken
from .models import MultiSignature


class SignatureBuilder:

    @overload
    def build(self, signer: ISigner) -> MultiSignature:
        ...

    @overload
    def build(self, signer: ISigner, *, sync: Literal[True]) -> MultiSignature:
        ...

    @overload
    def build(self, signer: ISigner, *, sync: Literal[False]) -> Awaitable[MultiSignature]:
        ...

    def compact(self) -> Self: ...
    def flattened(self) -> Self: ...
    def general(self) -> Self: ...

    def using(
        self,
        key: JSONWebKey | dict[str, Any] | str,
        *,
        alg: str | JSONWebAlgorithm | None = None
    ) -> Self:
        ...

    def with_algorithm(
        self,
        alg: str | JSONWebAlgorithm
    ) -> Self:
        ...

    def with_payload(
        self,
        payload: bytes | JSONWebToken | dict[str, Any],
        media_type: str | None = None
    ) -> Self:
        ...

    def with_signer(
        self,
        signer: ISigner
    ) -> Self:
        ...