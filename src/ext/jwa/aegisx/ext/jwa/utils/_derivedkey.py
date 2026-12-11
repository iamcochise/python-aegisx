from typing import NamedTuple

from aegisx.types import SymmetricEncryptionKey


class DerivedKey(NamedTuple):
    s: SymmetricEncryptionKey
    ct: bytes | None

    def __bytes__(self):
        return bytes(self.s)