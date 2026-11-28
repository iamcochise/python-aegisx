import secrets
from typing import cast
from typing import Any
from typing import ClassVar
from typing import Literal

import pydantic
from aegisx.core.crypto import Algorithm
from aegisx.types import SymmetricEncryptionKey
from libcanonical.types import Base64

from ._jsonwebkeybase import JSONWebKeyBase


T_LEN = 16


class SymmetricEncryptionJWK(
    JSONWebKeyBase[
        Literal['oct'],
        Literal['encrypt', 'decrypt', 'unwrapKey', 'wrapKey'],
        Literal['enc', 'sig']
    ]
):
    crv: ClassVar[None] = None
    thumbprint_claims = ['k', 'kty']

    k: Base64 = pydantic.Field(
        default=...,
        title="Key",
        description=(
            "The `k` (key value) parameter contains the value of the symmetric (or "
            "other single-valued) key. It is represented as the base64url encoding "
            "of the octet sequence containing the key value."
        )
    )

    @classmethod
    def generate(
        cls,
        alg: str | Algorithm | None = None,
        length: int | None = None,
        **kwargs: Any
    ):
        kwargs['kty'] = 'oct'
        if alg is not None and isinstance(alg, str):
            alg = Algorithm.model_validate(alg)
        if alg:
            length = length or alg.key_length
        if length is None:
            raise ValueError(
                'The "length" parameter is required because algorithm '
                f'{alg} does not specify a length.'
            )
        if alg is not None:
            kwargs['use'] = alg.use
        return cls.model_validate({
            **kwargs,
            'alg': alg,
            'kty': 'oct',
            'k': Base64(secrets.token_bytes(length))
        })

    @pydantic.model_validator(mode='before')
    def preprocess(
        cls,
        values: dict[str, Any] | Any
    ) -> dict[str, Any]:
        if not isinstance(values, dict):
            return values
        values = cast(dict[str, Any], values)
        if isinstance(values.get('key'), SymmetricEncryptionKey):
            key = values['key']
            values.update({'k': Base64(key.k)})
        if isinstance(values.get('alg'), Algorithm):
            alg = values['alg']
            values.setdefault('kty', alg.kty)
        return values

    def encryption_key(self):
        return SymmetricEncryptionKey(bytes(self.k))

    def get_private_key(self) -> Any:
        return SymmetricEncryptionKey(bytes(self.k))

    def is_asymmetric(self) -> bool:
        return False

    def public_key(self):
        # TODO: technically not a public key, but this method
        # is invoked while encrypting.
        return SymmetricEncryptionKey(bytes(self.k))

    def __bytes__(self):
        return bytes(self.k)