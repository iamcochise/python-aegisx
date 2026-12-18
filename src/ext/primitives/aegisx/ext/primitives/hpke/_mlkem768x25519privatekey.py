import hashlib
import secrets

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ._hpke import HPKEPrivateKey
from ._mlkem768x25519key import MLKEM768X25519Key
from ._mlkem768x25519publickey import MLKEM768X25519PublicKey


class MLKEM768X25519PrivateKey(MLKEM768X25519Key, HPKEPrivateKey[hpke.MLKEM768X25519PrivateKey]):
    __module__: str = 'aegisx.ext.primitives'

    @property
    def q(self):
        return self.__q

    @property
    def t(self):
        return self.__t

    @classmethod
    def generate(cls):
        """Generate a new X-Wing private key from a random 32-byte seed."""
        return cls.from_seed_bytes(secrets.token_bytes(32))

    @classmethod
    def from_seed_bytes(cls, seed: bytes):
        """Construct an X-Wing private key from a 32-byte ``seed``."""
        return cls(seed)

    def __init__(self, seed: bytes):
        if len(seed) != 32: # pragma: no cover
            raise ValueError('MLKEM768X25519PrivateKey seed must be exactly 32 bytes.')
        self.__e = hashlib.shake_256(seed).digest(96)
        self.__q = MLKEM768PrivateKey.from_seed_bytes(self.__e[:64])
        self.__t = X25519PrivateKey.from_private_bytes(self.__e[64:])
        self.__s = bytes(seed)
        self.__i = hpke.MLKEM768X25519PrivateKey(self.__q, self.__t)

    def implementation(self) -> hpke.MLKEM768X25519PrivateKey:
        return self.__i

    def private_bytes_raw(self):
        """Return the 32-byte X-Wing seed."""
        return self.__s

    def public_key(self):
        """Return the corresponding X-Wing public key."""
        return MLKEM768X25519PublicKey(
            self.__q.public_key(),
            self.__t.public_key()
        )