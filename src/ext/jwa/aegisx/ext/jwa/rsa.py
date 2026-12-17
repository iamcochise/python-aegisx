from typing import Any
from typing import Literal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.padding import AsymmetricPadding
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_modules import rfc4055
from pyasn1_modules import rfc5280

from .bases import SigningAlgorithm
from .bases import KeyEncryptionAlgorithm


class RSA:

    def __init__(
        self,
        name: str,
        padding: Literal['PKCSv1.5', 'OAEP', 'none'] = 'none',
        digestalg: Literal['sha1', 'sha256', 'sha384', 'sha512', 'none'] = 'none'
    ):
        self._padding = padding
        self._digestalg = digestalg


class RSA:
    __key_types__ = {'RSA'}
    digestalg: Literal['sha1','sha256','sha384','sha512', 'none']

    def __init__(self, digestalg: Literal['sha1','sha256','sha384','sha512', 'none']):
        self.digestalg = digestalg

    def get_digest_algorithm(self):
        match self.digestalg:
            case 'sha1':
                h = hashes.SHA1()
            case 'sha256':
                h = hashes.SHA256()
            case 'sha384':
                h = hashes.SHA384()
            case 'sha512':
                h = hashes.SHA512()
            case _:
                raise NotImplementedError
        return h

    def padding(self) -> AsymmetricPadding:
        a = self.get_digest_algorithm()
        return padding.PSS(
            mgf=padding.MGF1(a),
            salt_length=a.digest_size
        )


class RSASigningAlgorithm(RSA, SigningAlgorithm):

    def __init__(
        self,
        name: str, *,
        digestalg: Literal['sha1','sha256','sha384','sha512', 'none'],
        oid: str | None = None
    ):
        SigningAlgorithm.__init__(self, name, oid=oid)
        RSA.__init__(self, digestalg)


class RSAKeyEncryptionAlgorithm(RSA, KeyEncryptionAlgorithm):

    def __init__(
        self,
        name: str, *,
        digestalg: Literal['sha1','sha256','sha384','sha512', 'none'],
        oid: str | None = None
    ):
        KeyEncryptionAlgorithm.__init__(self, name, oid=oid)
        RSA.__init__(self, digestalg)

    def get_args(self) -> list[Any]:
        return [self.padding()]


class PS(RSASigningAlgorithm):
    __algorithms__ = {'PS256','PS384','PS512'}

    def preprocess_payload(self, payload: bytes) -> bytes:
        return payload

    def get_args(self) -> list[Any]:
        return [
            self.padding(),
            self.get_digest_algorithm()
        ]

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        h = self.get_digest_algorithm()
        match self.digestalg:
            case 'sha1'  : digest_oid = rfc4055.id_sha1
            case 'sha256': digest_oid = rfc4055.id_sha256
            case 'sha384': digest_oid = rfc4055.id_sha384
            case 'sha512': digest_oid = rfc4055.id_sha512
            case 'none':
                raise NotImplementedError
        hash_alg = rfc5280.AlgorithmIdentifier()
        hash_alg['algorithm'] = digest_oid
        hash_alg['parameters'] = univ.Null('')

        pss_params = rfc4055.RSASSA_PSS_params()
        pss_params['hashAlgorithm']['algorithm'] = digest_oid
        pss_params['hashAlgorithm']['parameters'] = univ.Null('')
        pss_params['maskGenAlgorithm']['algorithm'] = rfc4055.id_mgf1
        pss_params['maskGenAlgorithm']['parameters'] = encoder.encode(hash_alg)
        pss_params['saltLength'] = h.digest_size

        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = rfc4055.id_RSASSA_PSS
        alg_id['parameters'] = encoder.encode(pss_params)
        return alg_id


class RS(PS):
    __algorithms__ = {'RS256','RS384','RS512'}

    def padding(self):
        return padding.PKCS1v15()

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        assert self.oid
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = self.oid
        alg_id['parameters'] = univ.Null('')
        return alg_id


class PKCS(RSAKeyEncryptionAlgorithm):
    __algorithms__ = {'RSA_1'}

    def padding(self):
        return padding.PKCS1v15()


class OAEP(RSAKeyEncryptionAlgorithm):
    __algorithms__ = {'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512'}

    def padding(self):
        return padding.OAEP(
            mgf=padding.MGF1(algorithm=self.get_digest_algorithm()),
            algorithm=self.get_digest_algorithm(),
            label=None
        )
