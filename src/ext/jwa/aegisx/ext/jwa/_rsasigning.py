from typing import Any

from cryptography.hazmat.primitives.asymmetric import padding
from pyasn1.codec.der import encoder
from pyasn1.type import univ
from pyasn1_modules import rfc4055
from pyasn1_modules import rfc5280

from .bases import SigningAlgorithm
from .bases import RSAMixin


class RSASigningAlgorithm(RSAMixin, SigningAlgorithm):

    def __init__(
        self,
        name: str, *,
        digestmod: SigningAlgorithm.DigestAlgorithmLiteral,
        oid: str | None = None
    ):
        super().__init__(name, digestmod=digestmod, oid=oid)


class PS(RSASigningAlgorithm):
    __algorithms__ = {'PS256','PS384','PS512'}
    _padding = 'PSS'

    def preprocess_payload(self, payload: bytes) -> bytes:
        return payload

    def get_args(self) -> list[Any]:
        return [
            self.padding(),
            self.get_digest_algorithm()
        ]

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        h = self.get_digest_algorithm()
        assert h is not None
        assert self.digestmod != 'none'
        match self.digestmod:
            case 'sha1'  : digest_oid = rfc4055.id_sha1
            case 'sha256': digest_oid = rfc4055.id_sha256
            case 'sha384': digest_oid = rfc4055.id_sha384
            case 'sha512': digest_oid = rfc4055.id_sha512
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
    _padding = 'PKCSv1.5'

    def padding(self):
        return padding.PKCS1v15()

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        assert self.oid
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = self.oid
        alg_id['parameters'] = univ.Null('')
        return alg_id