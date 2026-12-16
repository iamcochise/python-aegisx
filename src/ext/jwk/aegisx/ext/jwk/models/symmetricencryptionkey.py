from typing import Literal

import pydantic
from libcanonical.types import Base64

from aegisx.types import SymmetricEncryptionKey as SymmetricEncryptionKeyImpl
from .jsonwebkeytype import JSONWebKeyType


class SymmetricEncryptionKey(
    JSONWebKeyType[
        Literal['oct'],
        Literal['encrypt', 'decrypt'],
        Literal['enc']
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

    def is_public(self) -> bool:
        return False

    def length(self) -> int:
        return len(self.k)

    def private_key(self) -> SymmetricEncryptionKeyImpl:
        return SymmetricEncryptionKeyImpl(k=self.k)

    def raw(self) -> bytes:
        return bytes(self.k)