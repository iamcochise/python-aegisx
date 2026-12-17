from typing import Literal

import pydantic
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from libcanonical.types import Base64

from aegisx.types import EllipticCurve
from .jsonwebkeytype import JSONWebKeyType


class EllipticCurvePublicKey(
    JSONWebKeyType[
        Literal['EC'],
        Literal['sign', 'verify', 'encrypt', 'decrypt', 'wrapKey', 'unwrapKey'],
        Literal['sig', 'enc']
    ]
):
    model_config = {
        'extra': 'forbid',
        'title': 'Elliptic Curve Public Key'
    }
    __algorithms__ = ['ES256', 'ES384', 'ES512']
    __thumbprint_claims__ = ["crv", "kty", "x", "y"]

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
        title="X coordinate",
        description=(
            "The `x` (x coordinate) parameter contains the x "
            "coordinate for the Elliptic Curve point. It is "
            "represented as the base64url encoding of the octet "
            "string representation of the coordinate, as defined "
            "in Section 2.3.5 of SEC1. The length of this octet "
            "string MUST be the full size of a coordinate for "
            "the curve specified in the `crv` parameter. For "
            "example, if the value of `crv` is `P-521`, the octet "
            "string must be 66 octets long."
        )
    )

    y: Base64 = pydantic.Field(
        default=...,
        title="Y coordinate",
        description=(
            "The `y` (y coordinate) parameter contains the y "
            "coordinate for the Elliptic Curve point. It is "
            "represented as the base64url encoding of the octet "
            "string representation of the coordinate, as defined "
            "in Section 2.3.5 of SEC1. The length of this octet "
            "string MUST be the full size of a coordinate for "
            "the curve specified in the `crv` parameter. For "
            "example, if the value of `crv` is `P-521`, the "
            "octet string must be 66 octets long."
        )
    )

    def as_public(self):
        key_ops: set[str] = set()
        match self.use:
            case 'sig': key_ops.add('verify')
            case 'enc': key_ops.add('wrapKey')
            case None: pass # pragma: no cover
        return EllipticCurvePublicKey.model_validate(
            {**self.model_dump(), 'key_ops': key_ops},
            extra='ignore'
        )

    def generate(self):
        assert self.crv.curve_class
        return ec.generate_private_key(curve=self.crv.curve_class())

    def is_public(self) -> bool:
        return True

    def pem(self) -> bytes:
        return self.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def public_key(self):
        return self.public_numbers().public_key()

    def public_numbers(self):
        assert self.crv.curve_class
        return ec.EllipticCurvePublicNumbers(
            curve=self.crv.curve_class(),
            x=int(self.x),
            y=int(self.y)
        )