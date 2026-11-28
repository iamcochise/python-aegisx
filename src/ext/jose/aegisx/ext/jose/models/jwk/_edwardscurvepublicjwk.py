from typing import cast
from typing import get_args
from typing import Any
from typing import Literal
from typing import Union

import pydantic
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from libcanonical.types import Base64

from aegisx.types import EllipticCurve
from ._jsonwebkeybase import JSONWebKeyBase


EdwardsCurvePublicKey = Union[
    Ed448PublicKey,
    Ed25519PublicKey,
    X448PublicKey,
    X25519PublicKey
]


class EdwardsCurvePublicJWK(
    JSONWebKeyBase[
        Literal['OKP'],
        Literal['sign', 'verify', 'wrapKey', 'unwrapKey']
    ]
):
    __supported_curves__ = {'Ed448', 'Ed25519', 'Sr25519', 'X448', 'X25519'}
    model_config = {
        'title': 'EdDSA Public Key'
    }
    thumbprint_claims = ["crv", "kty", "x"]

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

    @pydantic.model_validator(mode='before')
    def preprocess(
        cls,
        values: dict[str, Any] | EdwardsCurvePublicKey
    ) -> dict[str, Any]:
        key = None
        if isinstance(values, dict) and values.get('key'):
            key = values['key']
        elif isinstance(values, get_args(EdwardsCurvePublicKey)):
            key = values
            values = {}
        if key is not None:
            assert isinstance(values, dict)
            if not isinstance(key, get_args(EdwardsCurvePublicKey)):
                raise ValueError(
                    'The "key" parameter must be an instance of '
                    'EllipticCurvePrivateKey.'
                )
            key = cast(EdwardsCurvePublicKey, key)
            values.update({
                'kty': 'OKP',
                'alg': 'EdDSA' if isinstance(key, (Ed448PublicKey, Ed25519PublicKey)) else 'ECDH-ES',
                'use': 'sig' if isinstance(key, (Ed448PublicKey, Ed25519PublicKey)) else 'enc',
                'crv': type(key).__name__.replace('PublicKey', ''),
                'x': Base64(key.public_bytes_raw()),
            })
        assert isinstance(values, dict)
        return values

    @pydantic.field_validator('crv', mode='after')
    def validate_crv(cls, value: EllipticCurve) -> EllipticCurve:
        if str(value) not in cls.__supported_curves__:
            raise ValueError(f'Unsupported curve: {value}')
        return value

    def is_asymmetric(self) -> bool:
        return True

    def get_public_key(self):
        match str(self.crv):
            case 'Ed448':
                return Ed448PublicKey.from_public_bytes(self.x)
            case 'Ed25519':
                return Ed25519PublicKey.from_public_bytes(self.x)
            case 'X448':
                return X448PublicKey.from_public_bytes(self.x)
            case 'X25519':
                return X25519PublicKey.from_public_bytes(self.x)
            case _:
                raise NotImplementedError

    def public_key(self) -> Any:
        return self.get_public_key()