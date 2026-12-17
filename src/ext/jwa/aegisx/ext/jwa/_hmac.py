from typing import Any, Literal
from typing import TYPE_CHECKING

from .bases import SigningAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


class HS(SigningAlgorithm):
    __algorithms__ = {'HS1', 'HS256', 'HS384', 'HS512'}
    __key_types__ = {'oct'}
    __key_ops__ = {'sign', 'verify'}
    __usage__ = 'sig'

    def __init__(self, name: str, *, digestmod: SigningAlgorithm.DigestAlgorithmLiteral):
        super().__init__(name, digestmod=digestmod)
        match self.digestmod:
            case 'sha1': self._min_length = 16
            case 'sha256': self._min_length = 32
            case 'sha384': self._min_length = 48
            case 'sha512': self._min_length = 64
            case 'none': raise NotImplementedError

    def get_args(self) -> list[Any]:
        return [self.digestmod]

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length < self._min_length:
            raise ValueError(f"Key too short for {self}: got {k.length}, {self._min_length} required.")