from typing import overload
from typing import Awaitable
from typing import Literal
from typing import TYPE_CHECKING

from aegisx.protocols import IRandomGenerator
from .bases import ContentEncryptionAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


class AESContentEncryptionAlgorithm(ContentEncryptionAlgorithm):
    __key_types__ = {'oct'}
    Cipher = Literal['GCM', 'CBC']
    _mode: Cipher

    @property
    def mode(self):
        return self._mode

    def __init__(
        self,
        name: str,
        cipher: Cipher,
        l: int,
        *,
        iv: int,
        digestmod: ContentEncryptionAlgorithm.DigestAlgorithmLiteral = 'none'
    ):
        super().__init__(name, digestmod=digestmod)
        self._mode = cipher
        self._iv = iv
        self._keysize = l

    @overload
    def iv(self, random: IRandomGenerator) -> bytes:
        ...

    @overload
    def iv(self, random: IRandomGenerator, *, sync: Literal[True]) -> bytes:
        ...

    @overload
    def iv(self, random: IRandomGenerator, *, sync: Literal[False]) -> Awaitable[bytes]:
        ...

    def iv(self, random: IRandomGenerator, sync: bool = True):
        return random.token_bytes(self._iv, sync=sync)

    def keysize(self) -> int:
        # TODO: This hardcodes AES-CBC-HS
        return self._keysize if self.digestmod == 'none' else self._keysize * 2

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length != self.keysize():
            raise ValueError(
                f"Invalid key length for {self}: got {k.length}, "
                f"{self.keysize()} required."
            )