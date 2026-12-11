from typing import Any

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from libcanonical.types import Base64

from .kyberpublickey import KyberPublicKey


class KyberPrivateKey(KyberPublicKey):
    model_config = {
        'extra': 'forbid',
        'title': 'ML-KEM (Kyber) Private Key'
    }

    priv: Base64 = pydantic.Field(
        default=...,
        title="Private key",
        description=(
            "The `priv` parameter contains the Bas64-encoded private key."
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
        match len(self.pub):
            case 1184: return mlkem.MLKEM768PrivateKey.from_seed_bytes(self.priv)
            case 1568: return mlkem.MLKEM1024PrivateKey.from_seed_bytes(self.priv)
            case _: raise NotImplementedError