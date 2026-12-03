from typing import Literal

import pydantic
from cryptography.hazmat.primitives.asymmetric import rsa
from libcanonical.types import Base64

from .jwkbase import JWKBase


class RSAPublicKey(
    JWKBase[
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

    @property
    def impl(self) -> rsa.RSAPublicKey:
        return rsa.RSAPublicNumbers(n=int(self.n), e=int(self.e)).public_key()