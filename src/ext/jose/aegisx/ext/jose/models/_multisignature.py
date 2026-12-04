import pydantic

from ._container import Container
from ._jwsheader import JWSHeader
from ._signature import Signature


class MultiSignature(pydantic.BaseModel, Container):
    signatures: list[Signature] = pydantic.Field(
        default=[]
    )

    def signing_input(
        self,
        payload: bytes | None = None,
    ) -> tuple[bytes, JWSHeader, bytes]:
        raise NotImplementedError