from typing import ClassVar

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric import x448
from cryptography.hazmat.primitives.asymmetric import x25519

from ..utils import SharedKeyDeriver
from ._jsonwebalgorithm import JSONWebAlgorithm
from ._keyencryptionalgorithm import KeyEncryptionAlgorithm


class KeyAgreementAlgorithm(JSONWebAlgorithm):
    __deriver__: ClassVar[SharedKeyDeriver] = SharedKeyDeriver()
    __private_key_ops__ = {'unwrapKey'}
    __public_key_ops__ = {'wrapKey'}
    __key_ops__ = __private_key_ops__ | __public_key_ops__
    __usage__ = 'enc'

    def __init__(self, name: str, wrap: KeyEncryptionAlgorithm | None = None):
        super().__init__(name)
        self._wrap = wrap

    def can_derive(self) -> bool:
        return True

    def can_encrypt(self) -> bool:
        return not self.can_wrap()

    def can_wrap(self) -> bool:
        return self._wrap is not None

    def can_unwrap(self) -> bool:
        return self.can_wrap()

    def derive(
        self,
        enc: 'JSONWebAlgorithm',
        k: ec.EllipticCurvePrivateKey | x448.X448PrivateKey | x25519.X25519PrivateKey | mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey | mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey,
        p: ec.EllipticCurvePublicKey | x448.X448PublicKey | x25519.X25519PublicKey | mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey | bytes | None = None,
        apv: bytes | None = None,
        apu: bytes | None = None
    ):
        return self.__deriver__.derive(
            k,
            p=p,
            alg=self,
            enc=enc,
            wrp=self._wrap,
            apv=apv,
            apu=apu
        )

    def get_cek_algorithm(self) -> JSONWebAlgorithm | None:
        return self._wrap

    def get_key_ops(self):
        return self.get_public_key_ops() | self.get_private_key_ops()

    def get_private_key_ops(self):
        match self.can_wrap():
            case True:
                ops = {'unwrapKey'}
            case False:
                ops = {'decrypt'}
        return ops

    def get_public_key_ops(self):
        match self.can_wrap():
            case True:
                ops = {'wrapKey'}
            case False:
                ops = {'encrypt'}
        return ops

    def is_key_agreement(self):
        return True