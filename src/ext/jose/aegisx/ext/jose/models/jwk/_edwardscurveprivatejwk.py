from typing import Any

import pydantic
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from libcanonical.types import Base64

from aegisx.core.crypto import Algorithm
from aegisx.types import EllipticCurve
from ._edwardscurvepublicjwk import EdwardsCurvePublicJWK


class EdwardsCurvePrivateJWK(EdwardsCurvePublicJWK):
    model_config = {'title': 'EdDSA Private Key'}

    d: Base64 = pydantic.Field(
        default=...,
        title="Private key",
        description=(
            "Contains the private key encoded using the base64url encoding. "
            "This parameter MUST NOT be present for public keys."
        )
    )


    @classmethod
    def generate(
        cls,
        alg: str | Algorithm | None = None,
        crv: str | EllipticCurve | None = None,
        **kwargs: Any
    ):
        if alg is not None and isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
        if crv is not None and isinstance(crv, str):
            crv = EllipticCurve.new(crv)
        if alg is not None and alg.crv:
            if crv and crv != alg.crv:
                raise ValueError(
                    'The algorithm specified by the "alg" parameter must '
                    'use the same curve as specified by "crv".'
                )
            crv = alg.crv
        if crv is None:
            raise ValueError('The "crv" parameter is required.')
        match str(crv):
            case 'Ed448':
                alg = alg or Algorithm.model_validate('EdDSA')
                kwargs.update({
                    'use': 'sig'
                })
                k = Ed448PrivateKey.generate()
            case 'Ed25519':
                alg = alg or Algorithm.model_validate('EdDSA')
                kwargs.update({
                    'use': 'sig'
                })
                k = Ed25519PrivateKey.generate()
            case 'X448':
                alg = alg or Algorithm.model_validate('ECDH-ES')
                kwargs.update({
                    'use': 'enc'
                })
                k = X448PrivateKey.generate()
            case 'X25519':
                alg = alg or Algorithm.model_validate('ECDH-ES')
                kwargs.update({
                    'use': 'enc'
                })
                k = X25519PrivateKey.generate()
            case _:
                raise ValueError(f'Unsupported curve: {crv}')
        return cls.model_validate({
            **kwargs,
            'alg': alg,
            'kty': 'OKP',
            'crv': crv,
            'x': Base64(k.public_key().public_bytes_raw()),
            'd': Base64(k.private_bytes_raw())
        })

    @property
    def private_key(self):
        match str(self.crv):
            case 'Ed448':
                return Ed448PrivateKey.from_private_bytes(self.d)
            case 'Ed25519':
                return Ed25519PrivateKey.from_private_bytes(self.d)
            case 'X448':
                return X448PrivateKey.from_private_bytes(self.d)
            case 'X25519':
                return X25519PrivateKey.from_private_bytes(self.d)
            case _:
                raise NotImplementedError