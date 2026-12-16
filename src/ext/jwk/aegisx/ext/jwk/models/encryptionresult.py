import pydantic

from aegisx.ext.jwa import ContentEncryptionAlgorithm


class EncryptionResult(pydantic.BaseModel):
    ct: bytes
    iv: bytes | None = None
    enc: ContentEncryptionAlgorithm
    aad: bytes | None = None
    tag: bytes | None = None