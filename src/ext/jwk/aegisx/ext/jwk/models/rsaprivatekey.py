from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from libcanonical.types import Base64

from .rsapublickey import RSAPublicKey


class RSAPrivateKey(RSAPublicKey):
    model_config = {
        'extra': 'forbid',
        'title': 'RSA Private Key'
    }

    d: Base64
    p: Base64
    q: Base64
    dp: Base64
    dq: Base64
    qi: Base64

    def get_key_implementation(self) -> Any:
        return self.private_key()

    def is_public(self) -> bool:
        return False

    def pem(self) -> bytes:
        return self.private_key().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

    def private_key(self) -> rsa.RSAPrivateKey:
        return rsa.RSAPrivateNumbers(
            public_numbers=self.public_numbers(),
            d=int(self.d),
            p=int(self.p),
            q=int(self.q),
            dmp1=int(self.dp),
            dmq1=int(self.dq),
            iqmp=int(self.qi),
        ).private_key()