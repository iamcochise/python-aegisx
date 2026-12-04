import pydantic

from ._joseheader import JOSEHeader


class JWSHeader(JOSEHeader):
    b64: bool | None = pydantic.Field(
        default=None
    )