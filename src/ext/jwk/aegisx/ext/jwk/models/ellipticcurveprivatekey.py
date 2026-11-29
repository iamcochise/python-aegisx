import pydantic
from libcanonical.types import Base64

from .ellipticcurvepublickey import EllipticCurvePublicKey


class EllipticCurvePrivateKey(EllipticCurvePublicKey):
    model_config = {
        'extra': 'forbid',
        'title': 'Elliptic Curve Private Key'
    }

    d: Base64 = pydantic.Field(
        default=...,
        title="ECC private key",
        description=(
            "The `d` (ECC private key) parameter contains the elliptic "
            "curve private key value. It is represented as the base64url "
            "encoding of the octet string representation of the private "
            "key value, as defined in Section 2.3.7 of SEC1. The length "
            "of this octet string MUST be ceiling(log-base-2(n)/8) octets "
            "(where n is the order of the curve)."
        )
    )