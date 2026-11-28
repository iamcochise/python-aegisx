import pydantic

from aegisx.core.crypto import Algorithm


class BaseTokenRecipient(pydantic.BaseModel):

    @staticmethod
    def is_direct(alg: Algorithm):
        return alg.name in {'dir', 'ECDH-ES'}

    @staticmethod
    def is_key_agreement(alg: Algorithm):
        return alg.name in {'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'}