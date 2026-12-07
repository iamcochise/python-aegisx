from typing import Any, Literal

from aegisx.bases import SigningAlgorithmMixin

from .bases import JSONWebAlgorithm


class HS(JSONWebAlgorithm, SigningAlgorithmMixin):
    __algorithms__ = {'HS1', 'HS256', 'HS384', 'HS512'}
    __key_types__ = {'oct'}
    __key_ops__ = {'sign', 'verify'}
    __usage__ = 'sig'

    def __init__(self, name: str, *, digestalg: Literal['sha1','sha256','sha384','sha512']):
        super().__init__(name)
        self.digestalg = digestalg

    def get_args(self) -> list[Any]:
        return [self.digestalg]