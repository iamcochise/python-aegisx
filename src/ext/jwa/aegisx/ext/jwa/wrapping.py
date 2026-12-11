from typing import TYPE_CHECKING

from .bases import KeyEncryptionAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey

class AESKW(KeyEncryptionAlgorithm):
    __algorithms__ = {'A128KW','A192KW','A256KW'}
    __key_types__ = {'oct'}

    def __init__(self, name: str, n: int):
        super().__init__(name)
        self._length = n

    def keysize(self) -> int | None:
        return self._length

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length != self._length:
            raise ValueError(f"Invalid key length for {self}: got {k.length}, {self._length} required.")