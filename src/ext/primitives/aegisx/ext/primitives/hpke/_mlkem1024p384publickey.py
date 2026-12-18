from typing import Self

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ec import SECP384R1
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.serialization import PublicFormat

from ._hpke import HPKEPublicKey
from ._mlkem1024p384key import MLKEM1024P384Key


class MLKEM1024P384PublicKey(MLKEM1024P384Key, HPKEPublicKey[hpke.MLKEM1024P384PublicKey]):
    __module__: str = 'aegisx.ext.primitives'

    @classmethod
    def from_public_bytes(cls, p: bytes) -> Self:
        if len(p) != cls.LEN_PUB: # pragma: no cover
            raise ValueError('MLKEM1024P384PublicKey must be exactly 1665 bytes.')
        return cls(
            MLKEM1024PublicKey.from_public_bytes(p[:1568]),
            EllipticCurvePublicKey.from_encoded_point(SECP384R1(), p[1568:]),
        )

    def __init__(self, q: MLKEM1024PublicKey, t: EllipticCurvePublicKey):
        self.__q = q
        self.__t = t

    def implementation(self):
        return hpke.MLKEM1024P384PublicKey(self.__q, self.__t)

    def public_bytes_raw(self) -> bytes:
        return (
            self.__q.public_bytes_raw()
            + self.__t.public_bytes(
                Encoding.X962,
                PublicFormat.UncompressedPoint
            )
        )