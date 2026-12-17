from ._jsonwebalgorithm import JSONWebAlgorithm


class ContentEncryptionAlgorithm(JSONWebAlgorithm):
    __key_types__ = {'oct'}
    __private_key_ops__ = {'decrypt'}
    __public_key_ops__ = {'encrypt'}
    __usage__ = 'enc'

    def can_encrypt(self) -> bool:
        return True

    def can_sign(self) -> bool:
        return False

    def can_wrap(self) -> bool:
        return False