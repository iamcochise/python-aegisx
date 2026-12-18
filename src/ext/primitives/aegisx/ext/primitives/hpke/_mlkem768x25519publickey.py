from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from ._hpke import HPKEPublicKey
from ._mlkem768x25519key import MLKEM768X25519Key


class MLKEM768X25519PublicKey(MLKEM768X25519Key, HPKEPublicKey[hpke.MLKEM768X25519PublicKey]):
    __module__: str = 'aegisx.ext.primitives'

    @classmethod
    def from_public_bytes(cls, p: bytes):
        if len(p) != cls.LEN_PUB: # pragma: no cover
            raise ValueError('MLKEM768X25519PublicKey must be exactly 1216 bytes.')
        return cls(
            MLKEM768PublicKey.from_public_bytes(p[:1184]),
            X25519PublicKey.from_public_bytes(p[1184:]),
        )

    def __init__(self, q: MLKEM768PublicKey, t: X25519PublicKey):
        self.__q = q
        self.__t = t

    def implementation(self):
        return hpke.MLKEM768X25519PublicKey(self.__q, self.__t)

    def public_bytes_raw(self) -> bytes:
        """Return the concatenated 1216-byte raw X-Wing public key."""
        return (
            self.__q.public_bytes_raw()
            + self.__t.public_bytes_raw()
        )