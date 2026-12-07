from typing import Literal

from .bases import KeyEncryptionAlgorithm


class PBES(KeyEncryptionAlgorithm):
    __algorithms__ = {
        'PBES2-HS256+A128KW',
        'PBES2-HS384+A192KW',
        'PBES2-HS512+A256KW',
    }
    __key_types__ = {'oct'}

    def __init__(
        self,
        name: str,
        digestalg: Literal['sha256', 'sha384', 'sha512'],
        wrappingalg: Literal['A128KW', 'A192KW', 'A256KW']
    ):
        super().__init__(name)
        self.digestalg = digestalg