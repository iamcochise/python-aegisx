import re
from typing import ClassVar
from types import EllipsisType

from cryptography.hazmat.primitives.hpke import AEAD
from cryptography.hazmat.primitives.hpke import KEM
from cryptography.hazmat.primitives.hpke import KDF

from .bases import JSONWebAlgorithm


class HPKE(JSONWebAlgorithm):
    __algorithms__: ClassVar[set[str]] = set()
    __key_types__: ClassVar[set[str]] = {'EC', 'OKP', 'AKP'}
    __private_key_ops__: ClassVar[set[str]] = {'decrypt','unwrapKey'}
    __public_key_ops__: ClassVar[set[str]] = {'encrypt', 'wrapKey'}
    __usage__: ClassVar[str] = 'enc'

    @property
    def kty(self):
        # TODO: A very ugly hack because some HPKE modes are not yet supported
        # by cryptography.
        if self.kem == ... and re.match(r'HPKE\-(8|9|10|12|13)', self.name):
            return 'AKP'
        match self.kem:
            case KEM.MLKEM768       : kty = 'AKP'
            case KEM.MLKEM1024      : kty = 'AKP'
            case KEM.MLKEM1024_P384 : kty = 'AKP'
            case KEM.MLKEM768_X25519: kty = 'AKP'
            case KEM.P256           : kty = 'EC'
            case KEM.P384           : kty = 'EC'
            case KEM.P521           : kty = 'EC'
            case KEM.X25519         : kty = 'OKP'
            case _:
                raise NotImplementedError
        return kty

    @property
    def crv(self):
        match self.kem:
            case KEM.P256           : crv = 'P-256'
            case KEM.P384           : crv = 'P-384'
            case KEM.P521           : crv = 'P-521'
            case KEM.X25519         : crv = 'X25519'
            case _: crv = None
        return crv

    def __init__(
        self,
        name: str,
        kem: KEM | EllipsisType,
        kdf: KDF,
        aead: AEAD,
        integrated: bool
    ):
        super().__init__(name)
        self.kem = kem
        self.kdf = kdf
        self.aead = aead
        self.integrated = integrated

    def can_encrypt(self) -> bool:
        return self.integrated

    def can_wrap(self) -> bool:
        return not self.integrated

    def can_unwrap(self) -> bool:
        return not self.integrated

    def get_private_key_ops(self):
        match self.integrated:
            case True:
                return {'decrypt'}
            case False:
                return {'unwrapKey'}

    def get_public_key_ops(self):
        match self.integrated:
            case True:
                return {'encrypt'}
            case False:
                return {'wrapKey'}