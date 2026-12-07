from .algorithm import Algorithm


class EncryptionAlgorithm(Algorithm):

    def can_encrypt(self) -> bool:
        return True