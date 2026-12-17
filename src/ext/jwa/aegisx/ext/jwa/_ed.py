from typing import Any
from typing import Literal
from typing import TYPE_CHECKING

from pyasn1.type import univ
from pyasn1_modules import rfc5280

from .bases import SigningAlgorithm
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


class EdwardsCurveDSA(SigningAlgorithm):
    __algorithms__ = set()
    __key_types__ = {'OKP'}
    __curves__: set[str] = {'Ed448','Ed25519','Sr25519'}

    def __init__(
        self,
        name: str,
        crv: Literal['Ed448', 'Ed25519', 'Sr25519'] | None = None,
        oid: str | None = None
    ):
        super().__init__(name, oid=oid)
        if crv:
            self.__curves__ = {crv}

    def is_compatible(self, k: 'JSONWebKey'):
        return any([
            super().is_compatible(k),
            str(k.alg) == 'EdDSA' and str(k.crv) == self.name 
        ])

    def get_args(self) -> list[Any]:
        return []

    def get_rfc5280_identifier(self) -> rfc5280.AlgorithmIdentifier:
        assert self.oid
        alg_id = rfc5280.AlgorithmIdentifier()
        alg_id['algorithm'] = univ.ObjectIdentifier(self.oid)
        return alg_id
