from typing import Any
from typing import TypeVar

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class ICompatibilityTester:

    def sign_compact(
        self,
        ek: JSONWebKey,
        alg: str,
        payload: bytes,
        protected: dict[str, Any] | None = None,
        unprotected: dict[str, Any] | None = None
    ) -> str:
        ...

    def verify(
        self,
        k: JSONWebKey,
        token: str,
        decoder: type[T] = str
    ) -> T:
        ...

    def verify_jwt(
        self,
        k: JSONWebKey,
        token: str,
    ) -> JSONWebToken:
        ...