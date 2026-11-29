from typing import Literal

import pydantic
from libcanonical.types import Base64

from aegisx.types import EllipticCurve
from .jwkbase import JWKBase


class EdwardsCurvePublicKey(
    JWKBase[
        Literal['OKP'],
        Literal['sign', 'verify', 'encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
        Literal['sig', 'enc']
    ]
):
    model_config = {
        'extra': 'forbid',
        'title': 'Edwards Curve Public Key'
    }
    __algorithms__ = ['EdDSA', 'ECDH-ES']
    __thumbprint_claims__ = ["crv", "kty", "x"]

    crv: EllipticCurve = pydantic.Field(
        default=...,
        title="Curve",
        description=(
            "The `crv` (curve) parameter identifies the "
            "cryptographic curve used with the key."
        )
    )

    x: Base64 = pydantic.Field(
        default=...,
        title="Public key",
        description=(
            "Contains the public key encoded using the base64url encoding."
        )
    )