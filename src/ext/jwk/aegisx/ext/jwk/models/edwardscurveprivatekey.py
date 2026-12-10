from typing import Any

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import x448
from cryptography.hazmat.primitives.asymmetric import x25519
from libcanonical.types import Base64

from aegisx.types import RistrettoPrivateKey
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

    def is_public(self) -> bool:
        return False

    def pem(self) -> bytes:
        k = self.private_key()
        if isinstance(k, RistrettoPrivateKey):
            raise NotImplementedError
        return k.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

    def private_key(self) -> Any:
        match str(self.crv):
            case 'Ed448': return ed448.Ed448PrivateKey.from_private_bytes(self.d)
            case 'Ed25519': return ed25519.Ed25519PrivateKey.from_private_bytes(self.d)
            case 'Sr25519': return RistrettoPrivateKey(bytes(self.d), bytes(self.x))
            case 'X448': return x448.X448PrivateKey.from_private_bytes(self.d)
            case 'X25519': return x25519.X25519PrivateKey.from_private_bytes(self.d)
            case _: raise NotImplementedError