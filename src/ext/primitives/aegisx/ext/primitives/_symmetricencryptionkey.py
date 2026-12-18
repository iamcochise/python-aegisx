import secrets


class SymmetricEncryptionKey:
    __module__: str = 'aegisx.ext.primitives'

    @classmethod
    def generate(cls, length: int):
        return cls(secrets.token_bytes(length))

    def __init__(self, k: bytes):
        self.k = k

    def __bytes__(self):
        return self.k

    def __eq__(self, value: object) -> bool:
        if not isinstance(value, SymmetricEncryptionKey):
            return NotImplemented
        return self.k == value.k