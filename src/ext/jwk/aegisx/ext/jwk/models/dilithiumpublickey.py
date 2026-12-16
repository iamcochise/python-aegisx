from typing import Any, Literal
from typing import cast

import pydantic
import pydantic_core
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from libcanonical.types import Base64

from .jsonwebkeytype import JSONWebKeyType


class DilithiumPublicKey(
    JSONWebKeyType[
        Literal['AKP'],
        Literal['sign', 'verify'],
        Literal['sig']
    ]
):
    model_config = {
        'extra': 'forbid',
        'title': 'Dilithium Public Key'
    }
    __algorithms__ = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
    __thumbprint_claims__ = ['alg', 'kty', 'pub']

    pub: Base64 = pydantic.Field(
        default=...,
        title="Public key",
        description=(
            "The `pub` parameter is the Base64-encoded public key."
        )
    )

    @pydantic.model_validator(mode='after')
    def _validate_key_length(self):
        alg = cast(Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] | None, self.alg)
        if alg is None: # pragma: no cover
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                'The "alg" parameter is required for AKP keys.'
            )
        l = len(self.pub)
        err = False
        match alg: # pragma: no cover
            case 'ML-DSA-44':
                if l != 1312: err = True
            case 'ML-DSA-65':
                if l != 1952: err = True
            case 'ML-DSA-87':
                if l != 2592: err = True
        if err: # pragma: no cover
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                "Invalid public key length for {alg}: {l}",
                {'alg': str(alg), 'l': l}
            )
        return self

    def as_public(self):
        key_ops: set[str] = {'verify'}
        return DilithiumPublicKey.model_validate(
            {**self.model_dump(), 'key_ops': key_ops},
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
        assert self.alg is not None
        match str(self.alg):
            case 'ML-DSA-44': return mldsa.MLDSA44PublicKey.from_public_bytes(self.pub)
            case 'ML-DSA-65': return mldsa.MLDSA65PublicKey.from_public_bytes(self.pub)
            case 'ML-DSA-87': return mldsa.MLDSA87PublicKey.from_public_bytes(self.pub)
            case _: raise NotImplementedError