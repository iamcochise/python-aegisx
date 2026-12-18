import hmac
import secrets

from aegisx.ext.primitives import InvalidSignature


class SymmetricSigningKey:
    __module__: str = 'aegisx.types'

    @classmethod
    def generate(cls):
        return cls(secrets.token_bytes(64))

    def __init__(self, k: bytes):
        self.k = k

    def sign(
        self,
        message: bytes,
        dig: str
    ) -> bytes:
        m = hmac.new(self.k, message, dig)
        return m.digest()

    def verify(
        self,
        signature: bytes,
        message: bytes,
        dig: str
    ):
        # TODO: Check key length on verification.
        m = self.sign(message, dig)
        if not secrets.compare_digest(m, signature):
            raise InvalidSignature

    def __bytes__(self):
        return bytes(self.k)

    def __eq__(self, value: object) -> bool:
        if not isinstance(value, SymmetricSigningKey):
            return NotImplemented
        return self.k == value.k

    def __repr__(self): # pragma: no cover
        return f'<SymmetricSigningKey({len(self.k * 8)})>'