from typing import Any
from typing import TypeVar

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class ICompatibilityTester:

    def supports_alg(self, alg: str) -> bool: ...

    def sign_compact(
        self,
        ek: JSONWebKey,
        alg: str,
        payload: bytes,
        protected: dict[str, Any] | None = None,
        unprotected: dict[str, Any] | None = None
    ) -> bytes:
        ...

    def verify(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
        decoder: type[T] = str
    ) -> T:
        ...

    def verify_jwt(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
    ) -> JSONWebToken:
        ...