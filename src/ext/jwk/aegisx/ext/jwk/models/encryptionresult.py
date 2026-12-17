from typing import TYPE_CHECKING

import pydantic

from aegisx.ext.jwa import JSONWebAlgorithm
if TYPE_CHECKING:
    from .jsonwebkey import JSONWebKey


class EncryptionResult(pydantic.BaseModel):
    ct: bytes
    iv: bytes | None = None
    enc: JSONWebAlgorithm
    epk: 'JSONWebKey | None' = None 
    aad: bytes | None = None
    tag: bytes | None = None
    apu: bytes | None = None
    apv: bytes | None = None

    @pydantic.field_validator('epk', mode='after')
    @classmethod
    def _validate_epk(cls, epk: 'JSONWebKey | None'):
        if epk is not None and not epk.is_public():
            raise ValueError("The ephemeral key must be public")
        return epk