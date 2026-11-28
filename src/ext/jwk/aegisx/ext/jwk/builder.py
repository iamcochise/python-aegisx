import asyncio
from typing import Literal
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as _generate_rsa

from aegisx.ext.jwk.types import RSAKeyLength
from aegisx.ext.jwk.types import KeyUseType
from aegisx.ext.jwk.types import KeyOperationType
from .models import JSONWebKey


class JSONWebKeyBuilder:
    _kid: str | None = None
    _kty: Literal['EC', 'OKP', 'RSA'] = '' # type: ignore
    _key_ops: KeyOperationType | None = None
    _length: int | None = None
    _use: KeyUseType | None = None

    async def build(self) -> JSONWebKey:
        return await asyncio.to_thread(self.build_sync)

    def build_sync(self) -> JSONWebKey:
        match self._kty:
            case 'RSA':
                k = self._build_rsa()
            case _:
                raise NotImplementedError(self._kty)
        return k

    def kid(self, kid: str | None):
        self._kid = kid
        return self

    def rsa(self, length: RSAKeyLength):
        self._kty = 'RSA'
        self._length = length
        return self

    def use(self, use: KeyUseType | None):
        self._use = use
        return self

    def with_key_ops(self, key_ops: KeyOperationType | None):
        self._key_ops = key_ops
        return self

    def _build_rsa(self) -> JSONWebKey:
        if self._length is None:
            n = self.__class__.__name__
            raise ValueError(f"Specify the length of the RSA key with {n}.length()")
        k = _generate_rsa(public_exponent=65537, key_size=self._length)
        p = k.private_numbers()
        return JSONWebKey.model_validate({
            'key_ops': self._key_ops,
            'kty': self._kty,
            'kid': self._kid,
            'use': self._use,
            'e': p.public_numbers.e,
            'n': p.public_numbers.n,
            'd': p.d,
            'p': p.p,
            'q': p.q,
            'dp': p.dmp1,
            'dq': p.dmq1,
            'qi': p.iqmp
        })