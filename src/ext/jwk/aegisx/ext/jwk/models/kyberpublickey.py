from typing import Any, Literal

import pydantic
import pydantic_core
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from libcanonical.types import Base64

from .jsonwebkeytype import JSONWebKeyType


class KyberPublicKey(
    JSONWebKeyType[
        Literal['AKP'],
        Literal['wrapKey', 'unwrapKey'],
        Literal['enc']
    ]
):
    model_config = {
        'extra': 'forbid',
        'title': 'ML-KEM (Kyber) Public Key'
    }
    __algorithms__ = ['ML-KEM-768', 'ML-KEM-1024']
    __thumbprint_claims__ = ['alg', 'kty', 'pub']

    pub: Base64 = pydantic.Field(
        default=...,
        title="Public key",
        description=(
            "The `pub` parameter is the Base64-encoded public key."
        )
    )


    @pydantic.model_validator(mode='after')
    def _validate_akp(self):
        if self.alg is None: # pragma: no cover
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                'The "alg" parameter is required for AKP keys.'
            )
        return self

    def as_public(self):
        return KyberPublicKey.model_validate(
            self.model_dump(),
            extra='ignore'
        )

    def is_public(self) -> bool:
        return True

    def pem(self) -> bytes:
        return self.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key(self) -> Any:
        match len(self.pub):
            case 1184: return mlkem.MLKEM768PublicKey.from_public_bytes(self.pub)
            case 1568: return mlkem.MLKEM1024PublicKey.from_public_bytes(self.pub)
            case _: raise NotImplementedError