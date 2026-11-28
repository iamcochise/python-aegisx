from typing import ClassVar
from typing import Literal

import pydantic
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from libcanonical.types import Base64

from ._jsonwebkeybase import JSONWebKeyBase


class RSAPublicJWK(JSONWebKeyBase[
    Literal['RSA'],
    Literal['sign', 'verify', 'unwrapKey', 'wrapKey']
]):
    model_config = {
        'title': 'RSA Public Key'
    }

    crv: ClassVar[None] = None
    thumbprint_claims = ["e", "kty", "n"]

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

    @property
    def public_numbers(self) -> RSAPublicNumbers:
        return RSAPublicNumbers(n=int(self.n), e=int(self.e))

    def public_key(self):
        return self.public_numbers.public_key()

    def is_asymmetric(self) -> bool:
        return True