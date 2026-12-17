from typing import Any

from pyasn1.type import univ
from pyasn1_modules import rfc5280

from .bases import SigningAlgorithm


class MLDSA(SigningAlgorithm):
    __algorithms__ = {'ML-DSA-44','ML-DSA-65','ML-DSA-87'}
    __key_types__ = {'AKP'}

    def __init__(self, name: str, oid: str):
        super().__init__(name, oid=oid)

    def get_args(self) -> list[Any]:
        return []

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = univ.ObjectIdentifier(self.oid)
        return alg_id