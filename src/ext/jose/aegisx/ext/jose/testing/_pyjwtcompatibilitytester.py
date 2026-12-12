from typing import Any
from typing import TypeVar

import jwt
import pytest

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import inspect
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class PyJWTCompatibilityTester:

    def supports_alg(self, alg: str) -> bool:
        return not any([
            alg in {'EdDSA', 'Ed448', 'Ed25519'},
            alg.startswith('ML-DSA')
        ])

    def sign_compact(
        self,
        ek: JSONWebKey,
        alg: str,
        payload: bytes | dict[str, Any],
        protected: dict[str, Any] | None = None,
        unprotected: dict[str, Any] | None = None
    ) -> bytes:
        if not isinstance(payload, dict):
            # PyJWT only supports dictionary payloads.
            pytest.skip()
        match ek.is_symmetric():
            case True:
                k = ek.raw()
            case False:
                k = ek.pem()
        return jwt.encode(
            payload,
            k,
            algorithm=alg,
            headers={**(unprotected or {}), **(protected or {})}
        ).encode()

    def verify(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
        decoder: type[T] = str
    ):
        pytest.skip()

    def verify_jwt(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
    ) -> JSONWebToken:
        match k.is_symmetric():
            case True:
                p = k.raw()
            case False:
                p = k.pem()
        claims = jwt.decode(token, p, algorithms=[alg])
        return inspect(claims)