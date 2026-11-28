import struct
from typing import Any
from typing import Literal
from typing import Union
from typing import TYPE_CHECKING

import pydantic
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicNumbers
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurve
from libcanonical.utils.encoding import b64decode_int
from libcanonical.utils.encoding import b64encode_int
from libcanonical.types import Base64

from aegisx.core.crypto import Algorithm
from aegisx.types import EllipticCurve
from ._jsonwebkeybase import JSONWebKeyBase
from ._symmetricencryptionjwk import SymmetricEncryptionJWK
if TYPE_CHECKING:
    from aegisx.ext.jose.models import JSONWebKey


class EllipticCurvePublicJWK(
    JSONWebKeyBase[
        Literal['EC'],
        Literal['sign', 'verify', 'encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
    ]
):
    thumbprint_claims = ["crv", "kty", "x", "y"]
    model_config = {
        'title': 'Elliptic Curve Public Key'
    }

    crv: EllipticCurve = pydantic.Field(
        default=...,
        title="Curve",
        description=(
            "The `crv` (curve) parameter identifies the "
            "cryptographic curve used with the key."
        )
    )

    x: str = pydantic.Field(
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

    y: str = pydantic.Field(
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

    @property
    def public_numbers(self) -> EllipticCurvePublicNumbers:
        assert self.crv.curve_class
        return EllipticCurvePublicNumbers(
            curve=self.crv.curve_class(),
            x=b64decode_int(self.x),
            y=b64decode_int(self.y)
        )

    @pydantic.model_validator(mode='before')
    def preprocess(
        cls,
        values: dict[str, Any] | EllipticCurvePublicKey
    ) -> dict[str, Any]:
        key = None
        if isinstance(values, dict) and values.get('key'):
            key = values['key']
        elif isinstance(values, EllipticCurvePublicKey):
            key = values
            values = {}
        if key is not None:
            if not isinstance(key, EllipticCurvePublicKey):
                raise ValueError(
                    'The "key" parameter must be an instance of '
                    'EllipticCurvePrivateKey.'
                )
            n = key.public_numbers()
            values.update({
                'kty': 'EC',
                'crv': key.curve,
                'x': b64encode_int(n.x),
                'y': b64encode_int(n.y)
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
        if epk is not None:
            raise TypeError(
                'The "epk" parameter must be None when deriving '
                'from a public key.'
            )
        e = alg.epk(self.public_key())
        s = alg.derive(
            private=e,
            public=self.public_key(),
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

    def public_key(self):
        return self.public_numbers.public_key()

    def get_public_key(self) -> Any:
        return self.public_numbers.public_key()

    def is_asymmetric(self) -> bool:
        return True

    def otherinfo(
        self,
        alg: Algorithm,
        enc: Algorithm,
        length: int,
        apu: bytes = b'',
        apv: bytes = b'',
    ):
        # The AlgorithmID value is of the form Datalen || Data, where Data is a
        # variable-length string of zero or more octets, and Datalen is a fixed-length,
        # big-endian 32-bit counter that indicates the length (in octets) of Data.
        # In the Direct Key Agreement case, Data is set to the octets of the ASCII
        # representation of the "enc" Header Parameter value.  In the Key Agreement
        # with Key Wrapping case, Data is set to the octets of the ASCII representation
        # of the "alg" (algorithm) Header Parameter value.
        assert alg.name
        assert enc.name
        direct = alg.name == 'ECDH-ES'

        algorithm_id = enc.name if direct else alg.name
        otherinfo = struct.pack('>I', len(algorithm_id))
        otherinfo += str.encode(algorithm_id, 'ascii')

        # PartyUInfo
        otherinfo += struct.pack('>I', len(apu))
        otherinfo += apu

        # PartyVInfo
        otherinfo += struct.pack('>I', len(apv))
        otherinfo += apv

        # SuppPubInfo
        otherinfo += struct.pack('>I', length)
        return otherinfo