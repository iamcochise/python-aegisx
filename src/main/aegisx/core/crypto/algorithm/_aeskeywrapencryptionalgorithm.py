from typing import Literal

import pydantic
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from aegisx.types import EncryptionResult
from aegisx.types import SymmetricEncryptionKey
from aegisx.types import Undecryptable
from ._encryptionalgorithm import EncryptionAlgorithm


class AESKeyWrapEncryptionAlgorithm(EncryptionAlgorithm):
    model_config = {'populate_by_name': True}
    __supported_key_types__ = {'oct'}

    cip: Literal['AESWRAP'] = pydantic.Field(
        default=...
    )

    key_length: int = pydantic.Field(
        default=32,
        alias='len'
    )

    def generate(self):
        return SymmetricEncryptionKey.generate(self.key_length)

    def decrypt(
        self,
        key: SymmetricEncryptionKey,
        result: EncryptionResult
    ) -> bytes:
        try:
            return aes_key_unwrap(key.k, result.ct)
        except InvalidUnwrap:
            raise Undecryptable

    def encrypt(
        self,
        key: SymmetricEncryptionKey,
        plaintext: bytes,
        aad: bytes | None = None
    ):
        if len(plaintext) < 16:
            raise ValueError('The key to wrap must be at least 16 bytes')
        if len(key.k) not in {16, 24, 32}:
            raise ValueError(
                f'A wrapping key of {len(key.k)} is not a valid AES key '
                'length.'
            )
        return EncryptionResult(
            ct=aes_key_wrap(key.k, plaintext)
        )