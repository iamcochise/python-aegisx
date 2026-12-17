from typing import TYPE_CHECKING

from .bases import KeyEncryptionAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


class AESKeyWrapAlgorithm(KeyEncryptionAlgorithm):
    __key_types__ = {'oct'}

    def __init__(self, name: str, l: int):
        super().__init__(name)
        self._keysize = l

    def keysize(self) -> int:
        return self._keysize

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length != self.keysize():
            raise ValueError(
                f"Invalid key length for {self}: got {k.length}, "
                f"{self.keysize()} required."
            )