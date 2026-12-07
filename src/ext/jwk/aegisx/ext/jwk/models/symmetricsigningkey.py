from typing import Any
from typing import Literal

import pydantic
from libcanonical.types import Base64

from aegisx.types import SymmetricSigningKey as SymmetricSigningKeyImpl
from aegisx.ext.jwa import JSONWebAlgorithm
from ..types import KeyOperationSet
from .jwkbase import JWKBase


class SymmetricSigningKey(
    JWKBase[
        Literal['oct'],
        Literal['sign', 'verify'],
        Literal['sig']
    ]
):
    __thumbprint_claims__ = ['k', 'kty']

    k: Base64 = pydantic.Field(
        default=...,
        title="Key",
        description=(
            "The `k` (key value) parameter contains the value of the symmetric (or "
            "other single-valued) key. It is represented as the base64url encoding "
            "of the octet sequence containing the key value."
        )
    )

    @pydantic.model_validator(mode='after')
    def _validate_length(self, context: Any):
        self.use = 'sig'
        self.key_ops = KeyOperationSet({'sign', 'verify'})
        length = len(self.k)
        match length:
            case 32: self.alg = JSONWebAlgorithm.get('HS256')
            case 48: self.alg = JSONWebAlgorithm.get('HS384')
            case 64: self.alg = JSONWebAlgorithm.get('HS512')
            case _:
                raise ValueError(
                    'Symmetric signing key of type "oct" must be 32, 48 '
                    'or 64 bytes long.'
                )
        return self

    def is_public(self) -> bool:
        return False

    def private_key(self) -> Any:
        return SymmetricSigningKeyImpl(k=self.k)

    def public_key(self):
        return SymmetricSigningKeyImpl(k=self.k)