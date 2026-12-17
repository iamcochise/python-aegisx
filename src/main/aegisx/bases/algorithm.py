from abc import ABC
from typing import Any

from pyasn1_modules import rfc5280
from cryptography.hazmat.primitives import hashes


class Algorithm(ABC):
    """Base class for all algorithms, as an abstract container
    holding the parameters for a given signing or encryption
    method. An instance of :class:`Algorithm` may then be used
    to instruct a backend to perform the operation.
    """

    @property
    def oid(self):
        return self.get_oid()

    def can_encrypt(self) -> bool:
        raise NotImplementedError

    def can_sign(self) -> bool:
        raise NotImplementedError

    def can_wrap(self) -> bool:
        raise NotImplementedError

    def get_args(self) -> list[Any]:
        raise NotImplementedError

    def get_hasher(self) -> hashes.Hash:
        raise NotImplementedError

    def get_oid(self) -> str | None:
        raise NotImplementedError

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        raise NotImplementedError

    def keysize(self) -> int:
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

    def sign_null_params(self) -> bool:
        """Return a boolean indicating if NULL parameters must be
        signed (see :rfc:`5280`).
        """
        return False

    def __iter__(self):
        return iter(self.get_args())