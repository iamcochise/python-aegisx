from typing import Unpack

import pydantic
from aegisx.core.crypto import Algorithm
from libcanonical.types import Base64

from .models import JSONWebKey
from .models import JWEHeader
from .types import JWEHeaderDict


class TokenRecipient(pydantic.BaseModel):
    model_config = {
        'extra': 'forbid',
    }

    kek: JSONWebKey = pydantic.Field(
        default=...
    )

    header: JWEHeader = pydantic.Field(
        default=JWEHeader()
    )

    encrypted_key: Base64 = pydantic.Field(
        default_factory=Base64
    )

    alg: Algorithm

    @staticmethod
    def is_direct(alg: Algorithm):
        return alg.name in {'dir', 'ECDH-ES'}

    @staticmethod
    def is_key_agreement(alg: Algorithm):
        return alg.name in {'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'}

    @classmethod
    def fromkey(cls, k: JSONWebKey, **header: Unpack[JWEHeaderDict]):
        return cls.model_validate(
            obj={
                'alg': header.get('alg') or k.alg,
                'kek': k,
                'header': header,
            },
            context={'strict': False}
        )

    def as_recipient(self) -> dict[str, str]:
        jwe = {
            'header': self.header.urlencode(),
            'encrypted_key': self.encrypted_key.urlencode()
        }
        return {k: bytes.decode(v, 'ascii') for k, v in jwe.items() if v}

    def get_key_encryption_key(
        self,
        alg: Algorithm,
        enc: Algorithm
    ) -> tuple[Algorithm, JSONWebKey, JSONWebKey | None]:
        # In Key Agreement with Key Wrapping mode, the output of the Concat KDF
        # MUST be a key of the length needed for the specified key wrapping
        # algorithm.  In this case, the JWE Encrypted Key is the CEK wrapped
        # with the agreed-upon key.
        match self.is_key_agreement(alg):
            case True:
                shared, epk = self.kek.derive(alg=alg, enc=enc)
                assert shared.alg
                return shared.alg, shared, epk
            case False:
                return alg, self.kek, None

    async def encrypt(self, cek: JSONWebKey):
        if not self.is_direct(self.alg):
            result = await self.encrypt_cek(self.alg, cek)
            self.encrypted_key = Base64(result.ct)
            if result.epk:
                self.header.epk = result.epk
                self.header.apv = Base64(result.apv)
                self.header.apu = Base64(result.apu)
            if result.iv:
                self.header.iv = Base64(result.iv)
                self.header.tag = Base64(result.tag)

    async def encrypt_cek(
        self,
        alg: Algorithm,
        cek: JSONWebKey
    ):
        """Encrypt the Content Encryption Key (CEK) for the given
        recipient.
        """
        assert cek.alg
        alg, kek, epk = self.get_key_encryption_key(self.alg, cek.alg)
        result = kek.encrypt(bytes(cek), alg=alg)
        result.epk = epk
        return result