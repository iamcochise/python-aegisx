from typing import Any

from aegisx.bases import SigningAlgorithmMixin

from .bases import JSONWebAlgorithm


class MLDSA(JSONWebAlgorithm, SigningAlgorithmMixin):
    __algorithms__ = {'ML-DSA-44','ML-DSA-65','ML-DSA-87'}
    __key_types__ = {'AKP'}

    def __init__(self, name: str):
        super().__init__(name)

    def get_args(self) -> list[Any]:
        return []