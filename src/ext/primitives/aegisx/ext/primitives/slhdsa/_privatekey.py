from typing import Any
from typing import Self
from types import ModuleType

from libcanonical.utils.loader import import_symbol

from ._publickey import SLHDSAPublicKey


class SLHDSAPrivateKey(SLHDSAPublicKey):
    __module__: str = 'aegisx.ext.primitives'
    __s: bytes

    @classmethod
    def generate(
        cls,
        digestmod: SLHDSAPublicKey.DigestModLiteral
    ) -> Self:
        impl = import_symbol(f'pqcrypto.sign.slh_dsa_{digestmod}')
        p, s = impl.keygen()
        l = len(s) // 2
        assert s[l:] == p
        return cls(s, p, digestmod=digestmod, impl=impl)

    @classmethod
    def from_private_bytes(
        cls,
        s: bytes,
        params: SLHDSAPublicKey.DigestModLiteral
    ) -> Self:
        l = len(s) // 2
        return cls(s, s[l:], params, import_symbol(f'pqcrypto.sign.slh_dsa_{params}'))

    def __init__(
        self,
        s: bytes,
        p: bytes,
        digestmod: SLHDSAPublicKey.DigestModLiteral,
        impl: ModuleType
    ):
        self.__s = s
        super().__init__(p, digestmod, impl)

    def private_bytes_raw(self):
        return self.__s

    def sign(self, message: bytes) -> bytes:
        return self.impl.sign(self.__s, message)

    def __eq__(self, other: Any):
        if not isinstance(other, type(self)):
            return NotImplemented
        return self.private_bytes_raw() == other.private_bytes_raw()