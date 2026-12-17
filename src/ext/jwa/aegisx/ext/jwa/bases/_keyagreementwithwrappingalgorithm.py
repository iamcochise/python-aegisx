from ._keyagreementalgorithm import KeyAgreementAlgorithm
from ._keyencryptionalgorithm import KeyEncryptionAlgorithm


class KeyAgreementWithWrappingAlgorithm(KeyAgreementAlgorithm):

    def __init__(self, name: str, wrap: KeyEncryptionAlgorithm):
        super().__init__(name, wrap=wrap)
        self._wrap = wrap

    def get_derived_key_algorithm(self):
        return self._wrap

    def keysize(self) -> int:
        return self._wrap.keysize()

    def can_encrypt_multiple(self) -> bool:
        return True

    def can_sign(self) -> bool:
        return False