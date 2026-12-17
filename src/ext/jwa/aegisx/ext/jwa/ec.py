from binascii import hexlify
from typing import Any
from typing import Literal
from typing import TYPE_CHECKING

from pyasn1.type import univ
from pyasn1_modules import rfc5280
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives import hashes

from aegisx.types import EllipticCurve
from aegisx.core.crypto.utils import normalize_ec_signature
from .bases import SigningAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk import JSONWebKey


class ES(SigningAlgorithm):
    __algorithms__ = set()
    __key_types__ = {'EC'}
    __key_ops__ = {'sign', 'verify'}
    __usage__ = 'sig'

    @property
    def hash_algorithm(self):
        return self.get_digest_algorithm()

    def __init__(
        self,
        name: str,
        *,
        crv: Literal[
            'P-256',
            'P-256K',
            'P-384',
            'P-521',
            'B-256',
            'B-384',
            'B-512'
        ],
        digestalg: Literal['sha1','sha256','sha384','sha512'],
        oid: str | None = None
    ):
        super().__init__(name, oid=oid)
        curve = EllipticCurve.new(crv)
        assert curve and curve.curve_class
        self.curve_name = crv
        self.curve = curve.curve_class()
        self.digestalg = digestalg

    def is_compatible(self, k: 'JSONWebKey'):
        return super().is_compatible(k) and str(k.crv) == self.curve_name

    def preprocess_payload(self, payload: bytes) -> bytes:
        return payload

    def preprocess_signature(self, digest: bytes) -> bytes:
        r = digest[:len(digest) // 2]
        s = digest[len(digest) // 2:]
        return encode_dss_signature(
            int(hexlify(r), 16), int(hexlify(s), 16))

    def postprocess_signature(self, digest: bytes) -> bytes:
        assert self.curve
        return normalize_ec_signature(
            l=(self.curve.key_size + 7) // 8,
            sig=digest
        )

    def get_args(self) -> list[Any]:
        return [
            ec.ECDSA(self.hash_algorithm)
        ]

    def get_digest_algorithm(self) -> hashes.SHA256 | hashes.SHA384 | hashes.SHA512:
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

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        assert self.oid
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = univ.ObjectIdentifier(self.oid)
        return alg_id