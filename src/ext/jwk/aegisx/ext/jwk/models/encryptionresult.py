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