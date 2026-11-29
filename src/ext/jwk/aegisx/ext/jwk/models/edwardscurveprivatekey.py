import pydantic
from libcanonical.types import Base64

from .edwardscurvepublickey import EdwardsCurvePublicKey


class EdwardsCurvePrivateKey(EdwardsCurvePublicKey):
    model_config = {
        'extra': 'forbid',
        'title': 'Edwards Curve Private Key'
    }

    d: Base64 = pydantic.Field(
        default=...,
        title="Private key",
        description=(
            "Contains the private key encoded using the base64url encoding. "
            "This parameter MUST NOT be present for public keys."
        )
    )
