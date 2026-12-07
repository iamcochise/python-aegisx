from .wrapping import KeyEncryptionAlgorithm


class ECDH(KeyEncryptionAlgorithm):
    __key_types__ = {'EC', 'OKP'}
    __algorithms__ = {
        'ECDH-ES',
        'ECDH-ES+A128KW',
        'ECDH-ES+A192KW',
        'ECDH-ES+A256KW',
    }

    def __init__(self, name: str, wrap: KeyEncryptionAlgorithm | None = None):
        super().__init__(name)
        self._wrap = wrap