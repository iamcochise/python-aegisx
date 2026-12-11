
from .bases import KeyAgreementAlgorithm


class ECDH(KeyAgreementAlgorithm):
    __key_types__ = {'EC', 'OKP'}
    __algorithms__ = {
        'ECDH-ES',
        'ECDH-ES+A128KW',
        'ECDH-ES+A192KW',
        'ECDH-ES+A256KW',
    }

    def can_encrypt(self):
        return self._wrap is None

    def can_wrap(self) -> bool:
        return self._wrap is not None