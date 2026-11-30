import pydantic
from libcanonical.types import Base64


class Signature(pydantic.BaseModel):
    alg: str
    dig: Base64