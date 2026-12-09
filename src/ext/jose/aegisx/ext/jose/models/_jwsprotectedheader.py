import pydantic

from ._joseheader import JOSEHeader


class JWSProtectedHeader(JOSEHeader):
    b64: bool | None = pydantic.Field(
        default=None
    )