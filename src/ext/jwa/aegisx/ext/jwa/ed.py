from typing import Any, Literal

from aegisx.bases import SigningAlgorithmMixin

from .bases import JSONWebAlgorithm


class EdwardsCurveDSA(JSONWebAlgorithm, SigningAlgorithmMixin):
    __algorithms__ = set()
    __key_types__ = {'OKP'}
    __private_key_ops__ = {'sign'}
    __public_key_ops__ = {'verify'}
    __key_ops__ = __private_key_ops__ | __public_key_ops__
    __usage__ = 'sig'
    __curves__: set[str] = {'Ed448','Ed25519','Sr25519'}

    def __init__(
        self,
        name: str,
        crv: Literal['Ed448', 'Ed25519', 'Sr25519'] | None = None
    ):
        super().__init__(name)
        if crv:
            self.__curves__ = {crv}

    def get_args(self) -> list[Any]:
        return []