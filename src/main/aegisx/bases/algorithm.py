from abc import ABC
from typing import Any

from cryptography.hazmat.primitives import hashes


class Algorithm(ABC):
    """Base class for all algorithms, as an abstract container
    holding the parameters for a given signing or encryption
    method. An instance of :class:`Algorithm` may then be used
    to instruct a backend to perform the operation.
    """

    def can_encrypt(self) -> bool:
        return True

    def can_sign(self) -> bool:
        return False

    def can_wrap(self) -> bool:
        return False

    def get_args(self) -> list[Any]:
        raise NotImplementedError

    def get_hasher(self) -> hashes.Hash:
        raise NotImplementedError

    def preprocess_payload(self, payload: bytes) -> bytes:
        """Preprocesses ``payload`` as a signing input for a cryptographic
        digital signature algorithm.
        """
        return payload

    def preprocess_signature(self, digest: bytes) -> bytes:
        return digest

    def postprocess_signature(self, digest: bytes) -> bytes:
        return digest

    def __iter__(self):
        return iter(self.get_args())