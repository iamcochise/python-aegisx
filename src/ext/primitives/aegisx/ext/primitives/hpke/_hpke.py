from typing import Any
from typing import Generic
from typing import Self
from typing import TypeVar
from typing import Union

from cryptography.hazmat.primitives import hpke


T = TypeVar('T', bound=Any)


class HPKE(Generic[T]): # pragma: no cover
    LEN_PUB: int
    LEN_PRIV: int
    PublicKeyType = Union[
        hpke.MLKEM768X25519PublicKey,
        hpke.MLKEM768X25519PublicKey
    ]
    PrivateKeyType = Union[
        hpke.MLKEM768X25519PrivateKey,
        hpke.MLKEM1024P384PrivateKey
    ]
    kem: hpke.KEM

    @classmethod
    def from_public_bytes(cls, p: bytes) -> Self:
        raise NotImplementedError

    @classmethod
    def from_private_bytes(cls, k: bytes) -> Self:
        raise NotImplementedError

    def implementation(self) -> T:
        raise NotImplementedError


class HPKEPublicKey(Generic[T], HPKE[T]): # pragma: no cover

    def encrypt(self, pt: bytes, kdf: hpke.KDF, aead: hpke.AEAD):
        suite = hpke.Suite(self.kem, kdf, aead)
        return suite.encrypt(pt, self.implementation(), info=b'')

    def public_bytes_raw(self) -> bytes:
        raise NotImplementedError

    def __eq__(self, other: Any):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.public_bytes_raw() == other.public_bytes_raw()



class HPKEPrivateKey(Generic[T], HPKE[T]): # pragma: no cover

    @property
    def impl(self) -> HPKE.PrivateKeyType:
        raise NotImplementedError

    def decrypt(self, ct: bytes, kdf: hpke.KDF, aead: hpke.AEAD):
        suite = hpke.Suite(self.kem, kdf, aead)
        return suite.decrypt(ct, self.implementation(), info=b'')

    def private_bytes_raw(self) -> bytes:
        raise NotImplementedError

    def __eq__(self, other: Any):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.private_bytes_raw() == other.private_bytes_raw()