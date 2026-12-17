from ._jsonwebalgorithm import JSONWebAlgorithm


class KeyEncryptionAlgorithm(JSONWebAlgorithm):
    """Represent a key encryption algorithm from :rfc:`7518` and subsequent
    standards. Currently only RSA algorithms are key encryption algorithms.
    """
    __private_key_ops__ = {'unwrapKey'}
    __public_key_ops__ = {'wrapKey'}
    __key_ops__ = __private_key_ops__ | __public_key_ops__
    __usage__ = 'enc'

    def can_encrypt(self) -> bool:
        return False

    def can_sign(self) -> bool:
        return False

    def can_wrap(self) -> bool:
        return True

    def is_key_wrap(self) -> bool:
        return False