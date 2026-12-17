from typing import Any, Literal

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import x448
from cryptography.hazmat.primitives.asymmetric import x25519
from libcanonical.types import Base64

from aegisx.types import EllipticCurve
from aegisx.types import RistrettoPublicKey
from .jsonwebkeytype import JSONWebKeyType


class EdwardsCurvePublicKey(
    JSONWebKeyType[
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

    def as_public(self):
        key_ops: set[str] = set()
        match self.use:
            case 'sig': key_ops.add('verify')
            case 'enc': key_ops.add('wrapKey')
            case None: pass # pragma: no cover
        return EdwardsCurvePublicKey.model_validate(
            {**self.model_dump(), 'key_ops': key_ops},
            extra='ignore'
        )

    def generate(self) -> Any:
        match str(self.crv):
            case 'Ed448': k = ed448.Ed448PrivateKey.generate()
            case 'Ed25519': k = ed25519.Ed25519PrivateKey.generate()
            case 'X448': k = x448.X448PrivateKey.generate()
            case 'X25519': k = x25519.X25519PrivateKey.generate()
            case _: raise NotImplementedError
        return k

    def is_public(self) -> bool:
        return True

    def pem(self) -> bytes:
        k = self.public_key()
        if isinstance(k, RistrettoPublicKey):
            raise NotImplementedError
        return k.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key(self):
        match str(self.crv):
            case 'Ed448': return ed448.Ed448PublicKey.from_public_bytes(self.x)
            case 'Ed25519': return ed25519.Ed25519PublicKey.from_public_bytes(self.x)
            case 'Sr25519': return RistrettoPublicKey(self.x)
            case 'X448': return x448.X448PublicKey.from_public_bytes(self.x)
            case 'X25519': return x25519.X25519PublicKey.from_public_bytes(self.x)
            case _: raise NotImplementedError