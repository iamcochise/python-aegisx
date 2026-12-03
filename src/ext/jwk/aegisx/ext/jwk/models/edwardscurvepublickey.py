from typing import Literal

import pydantic
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import ed25519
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

    @property
    def impl(self) -> ed448.Ed448PublicKey | ed25519.Ed25519PublicKey:
        match str(self.crv):
            case 'Ed448': return ed448.Ed448PublicKey.from_public_bytes(self.x)
            case 'Ed25519': return ed25519.Ed25519PublicKey.from_public_bytes(self.x)
            case _: raise NotImplementedError