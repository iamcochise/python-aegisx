from typing import Any
from typing import Union
from typing import TYPE_CHECKING

import pydantic
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateNumbers
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from libcanonical.types import Base64
from libcanonical.utils.encoding import b64decode_int
from libcanonical.utils.encoding import b64encode_int

from aegisx.core.crypto import Algorithm
from aegisx.types import EllipticCurve
from ._ellipticcurvepublicjwk import EllipticCurvePublicJWK
from ._symmetricencryptionjwk import SymmetricEncryptionJWK
if TYPE_CHECKING:
    from aegisx.ext.jose.models import JSONWebKey


class EllipticCurvePrivateJWK(EllipticCurvePublicJWK):
    model_config = {
        'title': 'Elliptic Curve Private Key'
    }

    d: str = pydantic.Field(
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

    @property
    def private_numbers(self):
        return EllipticCurvePrivateNumbers(
            public_numbers=self.public_numbers,
            private_value=b64decode_int(self.d)
        )

    @property
    def private_key(self):
        return self.private_numbers.private_key()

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
        if crv.curve_class is None:
            raise ValueError(
                f'Curve {crv} can not be used with {cls.__name__}'
            )
        if not crv.curve_class:
            raise ValueError(f'Unsupported curve: {crv}')
        return cls.model_validate({
            **kwargs,
            'kty': 'EC',
            'alg': alg,
            'crv': crv,
            'key': generate_private_key(crv.curve_class())
        })

    @pydantic.model_validator(mode='before')
    def preprocess(
        cls,
        values: dict[str, Any] | EllipticCurvePrivateKey
    ) -> dict[str, Any]:
        key = None
        if isinstance(values, dict) and values.get('key'):
            key = values['key']
        elif isinstance(values, EllipticCurvePrivateKey):
            key = values
            values = {}
        if key is not None:
            if not isinstance(key, EllipticCurvePrivateKey):
                raise ValueError(
                    'The "key" parameter must be an instance of '
                    'EllipticCurvePrivateKey.'
                )
            n = key.private_numbers()
            values.update({
                'kty': 'EC',
                'crv': key.curve,
                'd': b64encode_int(n.private_value),
                'x': b64encode_int(n.public_numbers.x),
                'y': b64encode_int(n.public_numbers.y)
            })
        return values

    def derive(
        self,
        alg: Algorithm,
        enc: Algorithm,
        apu: bytes = b'',
        apv: bytes = b'',
        epk: Union['JSONWebKey', None] = None
    ) -> tuple[SymmetricEncryptionJWK, Any]:
        length = enc.key_length
        if alg.wrp:
            length = alg.wrp.key_length
        if length is None:
            raise ValueError(
                f'Algorithms {alg.name} do not specify the shared key '
                'length.'
            )
        if epk is None:
            e = alg.epk(self.private_key)
            p = e.public_key()
        else:
            e = self.private_key
            p = epk.public_key()
        s = alg.derive(
            private=self.private_key,
            public=p,
            otherinfo=self.otherinfo(alg, enc, length=length, apu=apu, apv=apv),
            length=length
        )
        return (
            SymmetricEncryptionJWK.model_validate({
                'kty': 'oct',
                'alg': alg.wrp or enc,
                'k': Base64(s.k)
            }),
            EllipticCurvePublicJWK.model_validate({
                'kty': 'ES',
                'key': e.public_key()
            }),
        )

    def get_public_key(self) -> EllipticCurvePublicJWK:
        return EllipticCurvePublicJWK.model_validate({
            **self.model_dump(exclude={'d'}),
            'key_ops': self.key_ops.public()
        })