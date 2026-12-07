from typing import Any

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

    def is_public(self) -> bool:
        return False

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