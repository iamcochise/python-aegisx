from typing import Any
from typing import Literal

import pydantic
from libcanonical.types import Base64

from aegisx.types import SymmetricSigningKey as SymmetricSigningKeyImpl
from ..types import KeyOperationSet
from .jsonwebkeytype import JSONWebKeyType


class SymmetricSigningKey(
    JSONWebKeyType[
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
        return self

    def get_key_implementation(self) -> Any:
        return self.private_key()

    def is_public(self) -> bool:
        return False

    def length(self) -> int:
        return len(self.k)

    def private_key(self) -> Any:
        return SymmetricSigningKeyImpl(k=self.k)

    def public_key(self):
        return SymmetricSigningKeyImpl(k=self.k)

    def raw(self) -> bytes:
        return bytes(self.k)