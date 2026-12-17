from ._jsonwebalgorithm import JSONWebAlgorithm
from ._contentencryptionalgorithm import ContentEncryptionAlgorithm


class DirectEncryption(JSONWebAlgorithm):

    def __init__(self, allowed: list[ContentEncryptionAlgorithm]):
        self._allowed = allowed