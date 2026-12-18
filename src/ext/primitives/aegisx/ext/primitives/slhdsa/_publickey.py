from typing import Any
from typing import Literal
from types import ModuleType

from cryptography.exceptions import InvalidSignature


class SLHDSAPublicKey:
    DigestModLiteral = Literal[
        'sha2_128s',
        'sha2_128f',
        'sha2_192s',
        'sha2_192f',
        'sha2_256s',
        'sha2_256f',
        'shake_128s',
        'shake_128f',
        'shake_192s',
        'shake_192f',
        'shake_256s',
        'shake_256f',
    ]

    __p: bytes
    __digestmod: DigestModLiteral

    @property
    def digestmod(self) -> DigestModLiteral:
        return self.__digestmod

    @property
    def impl(self) -> Any: # pragma: no cover
        return self.__impl

    def __init__(self, p: bytes, digestmod: DigestModLiteral, impl: ModuleType):
        self.__p = p
        self.__digestmod = digestmod
        self.__impl = impl

    def public_key(self) -> 'SLHDSAPublicKey':
        return SLHDSAPublicKey(self.__p, self.digestmod, self.impl)

    def verify(self, signature: bytes, message: bytes):
        try:
            if self.impl.verify(self.__p, message, signature) is False: # pragma: no cover
                raise InvalidSignature
        except Exception:
            raise InvalidSignature