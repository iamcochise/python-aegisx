from typing import Any, Literal

import pydantic
import pydantic_core
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from libcanonical.types import Base64

from .jsonwebkeytype import JSONWebKeyType


class RSAPublicKey(
    JSONWebKeyType[
        Literal['RSA'],
        Literal['sign', 'verify', 'unwrapKey', 'wrapKey'],
        Literal['sig', 'enc']
    ]
):
    model_config = {
        'extra': 'forbid',
        'title': 'RSA Public Key'
    }
    __algorithms__ = ['RS256', 'RS284', 'RS512', 'PS256', 'PS384', 'PS512']
    __thumbprint_claims__ = ["e", "kty", "n"]

    n: Base64 = pydantic.Field(
        default=...,
        title="Modulus",
        description=(
            "The `n` (modulus) parameter contains the modulus "
            "value for the RSA public key."
        )
    )

    e: Base64 = pydantic.Field(
        default=...,
        title="Exponent",
        description=(
            "The `e` (exponent) parameter contains the exponent "
            "value for the RSA public key."
        )
    )

    @pydantic.model_validator(mode='after')
    def _validate_key_length(self):
        if self.length() < 2048:
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                'An RSA key must be at least 2048 bits long.'
            )
        return self

    def as_public(self):
        key_ops: set[str] = set()
        match self.use:
            case 'sig': key_ops.add('verify')
            case 'enc': key_ops.add('wrapKey')
            case None: pass
        return RSAPublicKey.model_validate(
            {**self.model_dump(), 'key_ops': key_ops},
            extra='ignore'
        )

    def get_key_implementation(self) -> Any:
        return self.public_key()

    def is_public(self) -> bool:
        return True

    def length(self) -> int:
        return self.public_key().key_size

    def pem(self) -> bytes:
        return self.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key(self):
        return self.public_numbers().public_key()

    def public_numbers(self) -> rsa.RSAPublicNumbers:
        return rsa.RSAPublicNumbers(n=int(self.n), e=int(self.e))