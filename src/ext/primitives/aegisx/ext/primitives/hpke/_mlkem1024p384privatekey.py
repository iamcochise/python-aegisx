import hashlib
import secrets

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey

from ._hpke import HPKEPrivateKey
from ._mlkem1024p384key import MLKEM1024P384Key
from ._mlkem1024p384publickey import MLKEM1024P384PublicKey


_P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973


class MLKEM1024P384PrivateKey(MLKEM1024P384Key, HPKEPrivateKey[hpke.MLKEM1024P384PrivateKey]):
    __module__: str = 'aegisx.ext.primitives'

    @property
    def q(self):
        return self.__q

    @property
    def t(self):
        return self.__t

    @classmethod
    def generate(cls):
        return cls.from_seed_bytes(secrets.token_bytes(32))

    @classmethod
    def from_seed_bytes(cls, seed: bytes):
        return cls(seed)

    def __init__(self, seed: bytes):
        if len(seed) != 32: # pragma: no cover
            raise ValueError('MLKEM1024P384PrivateKey seed must be exactly 32 bytes.')
        self.__e = hashlib.shake_256(seed).digest(112)
        self.__q = MLKEM1024PrivateKey.from_seed_bytes(self.__e[:64])
        sk = int.from_bytes(self.__e[64:], 'big')
        if sk == 0 or sk >= _P384_ORDER: # pragma: no cover
            raise ValueError('P-384 scalar rejection sampling failed.')
        self.__t = ec.derive_private_key(sk, ec.SECP384R1())
        self.__s = bytes(seed)
        self.__i = hpke.MLKEM1024P384PrivateKey(self.__q, self.__t)

    def implementation(self) -> hpke.MLKEM1024P384PrivateKey:
        return self.__i

    def private_bytes_raw(self):
        return self.__s

    def public_key(self):
        return MLKEM1024P384PublicKey(
            self.__q.public_key(),
            self.__t.public_key()
        )