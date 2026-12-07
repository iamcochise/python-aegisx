from typing import Literal

from .bases import ContentEncryptionAlgorithm
from .bases import KeyEncryptionAlgorithm


class AESWrappingAlgorithm(KeyEncryptionAlgorithm):
    __key_types__ = {'oct'}
    __algorithms__ = {
        'A128GCMKW',
        'A192GCMKW',
        'A256GCMKW'
    }

    def __init__(
        self,
        name: str,
        *,
        l: int
    ):
        super().__init__(name)
        self._keylen = l


class AESEncryptionAlgorithm(ContentEncryptionAlgorithm):
    __algorithms__ = {
        'A128CBC-HS256',
        'A192CBC-HS384',
        'A256CBC-HS512',
        'A128GCM',
        'A192GCM',
        'A256GCM'
    }

    def __init__(
        self,
        name: str,
        *,
        l: int,
        mode: Literal['GCM', 'CBC'],
        digestmod: Literal['sha256', 'sha384', 'sha512'] | None = None
    ):
        super().__init__(name)
        self._digestmod = digestmod
        self._keylen = l
        self._mode = mode