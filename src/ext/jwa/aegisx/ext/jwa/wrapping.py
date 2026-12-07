from .bases import KeyEncryptionAlgorithm


class AESKW(KeyEncryptionAlgorithm):
    __algorithms__ = {'A128KW','A192KW','A256KW'}
    __key_types__ = {'oct'}

    def __init__(self, name: str, n: int):
        super().__init__(name)
        self._length = n