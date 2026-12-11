from typing import Any, Literal

from .bases import SigningAlgorithm


class EdwardsCurveDSA(SigningAlgorithm):
    __algorithms__ = set()
    __key_types__ = {'OKP'}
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