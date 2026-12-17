from abc import ABC
import hmac
from typing import Any
from typing import Literal

from pyasn1_modules import rfc5280
from cryptography.hazmat.primitives import hashes


DigestAlgorithmLiteral = Literal[
    'sha1',
    'sha256',
    'sha384',
    'sha512',
    'none'
]


class Algorithm(ABC):
    """Base class for all algorithms, as an abstract container
    holding the parameters for a given signing or encryption
    method. An instance of :class:`Algorithm` may then be used
    to instruct a backend to perform the operation.
    """
    DigestAlgorithmLiteral = DigestAlgorithmLiteral
    _digestmod: DigestAlgorithmLiteral

    @property
    def digestmod(self) -> DigestAlgorithmLiteral:
        return self._digestmod

    @property
    def oid(self):
        return self.get_oid()

    def __init__(
        self,
        digestmod: DigestAlgorithmLiteral = 'none',
        oid: str | None = None
    ) -> None:
        self._digestmod = digestmod
        self._oid = oid

    def can_encrypt(self) -> bool:
        raise NotImplementedError

    def can_sign(self) -> bool:
        raise NotImplementedError

    def can_wrap(self) -> bool:
        raise NotImplementedError

    def get_args(self) -> list[Any]:
        raise NotImplementedError

    def get_digest_algorithm(self) -> hashes.HashAlgorithm | None:
        """Returns the digest algorithm used by this :class:`Algorithm`."""
        match self._digestmod:
            case 'sha1':
                h = hashes.SHA1()
            case 'sha256':
                h = hashes.SHA256()
            case 'sha384':
                h = hashes.SHA384()
            case 'sha512':
                h = hashes.SHA512()
            case 'none':
                h = None
            case _:
                raise NotImplementedError
        return h

    def get_hasher(self) -> hashes.Hash:
        raise NotImplementedError

    def get_oid(self) -> str | None:
        raise NotImplementedError

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        raise NotImplementedError

    def hmac(self, k: bytes, buf: bytes | list[bytes]):
        if self.digestmod == 'none':
            raise NotImplementedError
        h = hmac.new(k, None, self.digestmod)
        for s in (buf if isinstance(buf, list) else [buf]):
            h.update(s)
        return h.digest()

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