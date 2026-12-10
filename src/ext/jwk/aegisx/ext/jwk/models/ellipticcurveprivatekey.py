from typing import Any

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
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

    def is_public(self) -> bool:
        return False

    def pem(self) -> bytes:
        return self.private_key().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

    def private_key(self) -> Any:
        assert self.crv.curve_class
        private_numbers = ec.EllipticCurvePrivateNumbers(
            private_value=int(self.d),
            public_numbers=self.public_numbers()
        )
        return private_numbers.private_key()