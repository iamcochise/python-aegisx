from typing import Literal

import pydantic
from libcanonical.types import Base64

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