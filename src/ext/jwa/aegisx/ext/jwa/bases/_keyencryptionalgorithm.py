from aegisx.bases import EncryptionAlgorithm

from ._jsonwebalgorithm import JSONWebAlgorithm


class KeyEncryptionAlgorithm(EncryptionAlgorithm, JSONWebAlgorithm):
    __private_key_ops__ = {'unwrapKey'}
    __public_key_ops__ = {'wrapKey'}
    __key_ops__ = __private_key_ops__ | __public_key_ops__
    __usage__ = 'enc'

    def can_encrypt(self) -> bool:
        return False

    def can_wrap(self) -> bool:
        return True