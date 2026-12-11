from typing import Literal
from typing import TYPE_CHECKING

from .bases import ContentEncryptionAlgorithm
from .bases import KeyEncryptionAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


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

    def keysize(self) -> int | None:
        return self._keylen

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length != self._keylen:
            raise ValueError(f"Invalid key length for {self}: got {k.length}, {self._keylen} required.")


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

    def keysize(self) -> int | None:
        return self._keylen

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length != self._keylen:
            raise ValueError(f"Invalid key length for {self}: got {k.length}, {self._keylen} required.")