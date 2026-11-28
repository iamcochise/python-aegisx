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