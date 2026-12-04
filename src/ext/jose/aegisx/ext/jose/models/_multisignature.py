import pydantic

from ._container import Container
from ._signature import Signature


class MultiSignature(pydantic.BaseModel, Container):
    signatures: list[Signature] = pydantic.Field(
        default=[]
    )