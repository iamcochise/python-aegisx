from typing import Any, Literal
from typing import TYPE_CHECKING

from aegisx.bases import SigningAlgorithmMixin

from .bases import JSONWebAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk import JSONWebKey


class HS(JSONWebAlgorithm, SigningAlgorithmMixin):
    __algorithms__ = {'HS1', 'HS256', 'HS384', 'HS512'}
    __key_types__ = {'oct'}
    __key_ops__ = {'sign', 'verify'}
    __usage__ = 'sig'

    def __init__(self, name: str, *, digestalg: Literal['sha1','sha256','sha384','sha512']):
        super().__init__(name)
        self.digestalg = digestalg
        match digestalg:
            case 'sha1': self._min_length = 16
            case 'sha256': self._min_length = 32
            case 'sha384': self._min_length = 48
            case 'sha512': self._min_length = 64

    def get_args(self) -> list[Any]:
        return [self.digestalg]

    def validate_key(self, k: 'JSONWebKey'):
        super().validate_key(k)
        if k.length < self._min_length:
            raise ValueError(f"Key too short for {self}: got {k.length}, {self._min_length} required.")