from typing import Any
from typing import TypeVar

import joserfc.jwk
import joserfc.jws
import pydantic
from libcanonical.utils.encoding import b64encode_json

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import inspect
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class JOSERFCCompatibilityTester:

    def supports_alg(self, alg: str) -> bool:
        return not any([
            alg in {'EdDSA'},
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
        return joserfc.jws.serialize_compact(
            {**(protected or {}), 'alg': alg},
            payload,
            joserfc.jwk.import_key(ek.dump()),
            algorithms=[alg]
        ).encode()

    def verify(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
        decoder: type[T] = str
    ):
        adapter = pydantic.TypeAdapter(decoder)
        jws = joserfc.jws.deserialize_compact(
            token,
            joserfc.jwk.import_key(k.dump()),
            algorithms=[alg]
        )
        return adapter.validate_python(jws.payload)

    def verify_jwt(
        self,
        k: JSONWebKey,
        alg: str,
        token: str,
    ) -> JSONWebToken:
        jws = joserfc.jws.deserialize_compact(
            token,
            joserfc.jwk.import_key(k.dump()),
            algorithms=[alg]
        )
        return inspect(jws.payload)