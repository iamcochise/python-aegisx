from typing import Literal
from typing import cast

import pydantic
from libcanonical.types import Base64

from .jwkbase import JWKBase


class DilithiumPublicKey(
    JWKBase[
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

    @pydantic.field_validator('alg', mode='before')
    @classmethod
    def _validate_alg(cls, value: str | None):
        if value is None:
            raise ValueError('The "alg" parameter is required for Dilithium keys.')
        return value

    @pydantic.model_validator(mode='after')
    def _validate_key_length(self):
        alg = cast(Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] | None, self.alg)
        if alg is None: # pragma: no cover
            raise ValueError('The "alg" parameter is required for Dilithium keys.')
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
            raise ValueError(f"Invalid public key length for {alg}: {l}")
        return self