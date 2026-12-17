from ._jsonwebalgorithm import JSONWebAlgorithm


class SigningAlgorithm(JSONWebAlgorithm):
    __usage__ = 'sig'
    __private_key_ops__ = {'sign'}
    __public_key_ops__ = {'verify'}
    __key_ops__ = __private_key_ops__ | __public_key_ops__

    def can_encrypt(self) -> bool:
        return False

    def can_sign(self) -> bool:
        return True

    def can_wrap(self) -> bool:
        return False