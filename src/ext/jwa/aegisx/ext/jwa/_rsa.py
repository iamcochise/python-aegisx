from typing import Any

from .bases import KeyEncryptionAlgorithm
from .bases import RSAMixin


class RSAKeyEncryptionAlgorithm(KeyEncryptionAlgorithm, RSAMixin):
    key_management_mode = 'KEY_ENCRYPTION'

    def __init__(
        self,
        name: str,
        padding: RSAMixin.PaddingLiteral,
        digestmod: RSAMixin.DigestModLiteral = 'none'
    ):
        super().__init__(name=name)
        self._padding = padding
        self._digestmod = digestmod

    def get_args(self) -> list[Any]:
        return [self.padding()]