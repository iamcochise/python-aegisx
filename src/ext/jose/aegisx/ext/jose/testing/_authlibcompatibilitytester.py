from typing import Any
from typing import TypeVar

import pydantic
from authlib import jose
from libcanonical.utils.encoding import b64encode_json

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import inspect
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class AuthlibCompatibilityTester:

    def supports_alg(self, alg: str) -> bool:
        return not any([
            alg in {'Ed448', 'Ed25519'},
            alg.startswith('ML-DSA')
        ])

    def sign_compact(
        self,
        ek: JSONWebKey,
        alg: str,
        payload: bytes | dict[str, Any],
        protected: dict[str, Any] | None = None,
    ) -> bytes:
        if isinstance(payload, dict):
            payload = b64encode_json(payload)
        jws = jose.JsonWebSignature(algorithms=[alg])
        return jws.serialize_compact( # type: ignore
            {**(protected or {}), 'alg': alg},
            payload,
            jose.JsonWebKey.import_key(ek.dump())
        )

    def verify(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
        decoder: type[T] = str
    ):
        adapter = pydantic.TypeAdapter(decoder)
        jws = jose.JsonWebSignature()
        data = jws.deserialize_compact(token, jose.JsonWebKey.import_key(k.dump())) # type: ignore
        return adapter.validate_python(data['payload'])

    def verify_jwt(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
    ) -> JSONWebToken:
        claims = jose.jwt.decode(token, jose.JsonWebKey.import_key(k.dump())) # type: ignore
        return inspect(claims)