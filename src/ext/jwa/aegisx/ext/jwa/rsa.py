from typing import Any
from typing import Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from aegisx.bases import SigningAlgorithmMixin
from .bases import JSONWebAlgorithm
from .bases import KeyEncryptionAlgorithm


class RSA(JSONWebAlgorithm):
    __key_types__ = {'RSA'}


class RSASigningAlgorithm(SigningAlgorithmMixin, RSA):
    __usage__ = 'sig'
    __key_ops__ = {'sign', 'verify'}
    digestalg: Literal['sha1','sha256','sha384','sha512']

    def __init__(self, name: str, *, digestalg: Literal['sha1','sha256','sha384','sha512']):
        super().__init__(name)
        self.digestalg = digestalg


class RSAEncryptionAlgorithm(KeyEncryptionAlgorithm):
    __key_types__ = {'RSA'}
    __usage__ = 'enc'
    __key_ops__ = {'wrapKey', 'unwrapKey'}


class PS(RSASigningAlgorithm):
    __algorithms__ = {'PS256','PS384','PS512'}
    padding_length = padding.PSS.MAX_LENGTH

    @property
    def hash_algorithm(self):
        match self.digestalg:
            case 'sha256':
                h = hashes.SHA256()
            case 'sha384':
                h = hashes.SHA384()
            case 'sha512':
                h = hashes.SHA512()
            case _:
                raise NotImplementedError
        return h

    @property
    def padding(self) -> padding.PKCS1v15 | padding.PSS:
        match self.digestalg:
            case 'sha256': a = hashes.SHA256()
            case 'sha384': a = hashes.SHA384()
            case 'sha512': a = hashes.SHA512()
            case _:
                raise NotImplementedError
        return padding.PSS(
            mgf=padding.MGF1(a),
            salt_length=a.digest_size
        )

    def preprocess_payload(self, payload: bytes) -> bytes:
        return payload

    def get_args(self) -> list[Any]:
        return [
            self.padding,
            self.hash_algorithm
        ]


class RS(PS):
    __algorithms__ = {'RS256','RS384','RS512'}

    @property
    def padding(self):
        return padding.PKCS1v15()


class PKCS(RSAEncryptionAlgorithm):
    __algorithms__ = {'RSA_1'}


class OAEP(RSAEncryptionAlgorithm):
    __algorithms__ = {'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512'}

    def __init__(self, name: str, *, digestalg: Literal['sha1','sha256','sha384','sha512']):
        super().__init__(name)
        self.digestalg = digestalg