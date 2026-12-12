import json
from typing import Any
from typing import TypeVar

import jwcrypto.jwk
import jwcrypto.jws
import jwcrypto.jwt
import pydantic

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken
from aegisx.ext.jwt import inspect


T = TypeVar('T')


class JWCryptoCompatibilityTester:

    def supports_alg(self, alg: str) -> bool:
        return True

    def sign_compact(
        self,
        ek: JSONWebKey,
        alg: str,
        payload: bytes | dict[str, Any],
        protected: dict[str, Any] | None = None,
        unprotected: dict[str, Any] | None = None
    ) -> bytes:
        if isinstance(payload, dict):
            payload = str.encode(json.dumps(payload), 'utf-8')
        k = jwcrypto.jwk.JWK.from_json(ek.dumps()) # type: ignore
        s = jwcrypto.jws.JWS(payload=payload)
        s.add_signature(k, protected={'alg': alg}) # type: ignore
        return s.serialize(compact=True).encode()

    def verify(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
        decoder: type[T] = str
    ):
        adapter = pydantic.TypeAdapter(decoder)
        ek = jwcrypto.jwk.JWK.from_json(k.dumps()) # type: ignore
        jws = jwcrypto.jws.JWS.from_jose_token(token)
        jws.verify(ek, alg=alg) # type: ignore
        return adapter.validate_python(jws.payload) # type: ignore

    def verify_jwt(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
    ) -> JSONWebToken:
        ek = jwcrypto.jwk.JWK.from_json(k.dumps()) # type: ignore
        jwt = jwcrypto.jwt.JWT()
        jwt.deserialize(token) # type: ignore
        jwt.validate(ek)
        return inspect(jwt.claims)