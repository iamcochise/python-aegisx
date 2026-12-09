from typing import TypeVar

import jwt
import pydantic

from aegisx.ext.jwk import JSONWebKey
from aegisx.ext.jwt import JSONWebToken


T = TypeVar('T')


class PyJWTCompatibilityTester:

    def verify(
        self,
        k: JSONWebKey,
        token: str,
        decoder: type[T] = str
    ) -> T:
        adapter = pydantic.TypeAdapter(decoder)
        raise NotImplementedError

    def verify_jwt(
        self,
        k: JSONWebKey,
        token: str,
    ) -> JSONWebToken:
        raise NotImplementedError