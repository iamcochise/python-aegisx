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

    def __init__(
        self,
        s: bytes,
        p: bytes,
        digestmod: SLHDSAPublicKey.DigestModLiteral,
        impl: ModuleType
    ):
        self.__s = s
        super().__init__(p, digestmod, impl)

    def sign(self, message: bytes) -> bytes:
        return self.impl.sign(self.__s, message)