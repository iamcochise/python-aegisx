from typing import ClassVar

from ..utils import SharedKeyDeriver
from ._jsonwebalgorithm import JSONWebAlgorithm
from ._keyencryptionalgorithm import KeyEncryptionAlgorithm


class KeyAgreementAlgorithm(JSONWebAlgorithm):
    __deriver__: ClassVar[SharedKeyDeriver] = SharedKeyDeriver()
    __key_types__ = {'EC', 'OKP'}
    __private_key_ops__ = set()
    __public_key_ops__ = set()
    __key_ops__ = __private_key_ops__ | __public_key_ops__
    __usage__ = 'enc'
    __algorithms__ = {
        'ECDH-ES',
        'ECDH-ES+A128KW',
        'ECDH-ES+A192KW',
        'ECDH-ES+A256KW',
    }

    @property
    def enc(self):
        return self._wrap

    def __init__(self, name: str, wrap: KeyEncryptionAlgorithm | None = None):
        super().__init__(name)
        self._wrap = wrap

    def can_sign(self) -> bool:
        return False