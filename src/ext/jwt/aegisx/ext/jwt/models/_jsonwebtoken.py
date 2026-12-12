from typing import ClassVar
from typing import Self
from typing import TYPE_CHECKING

import pydantic
from libcanonical.types import NumericDate
from libcanonical.utils.encoding import b64encode

from aegisx.ext.jwt.types import AudienceSet
from aegisx.ext.jwt.types import StringOrURI
if TYPE_CHECKING:
    from ._tokenvalidationcontext import TokenValidationContext


class JSONWebToken(pydantic.BaseModel):
    """Represents a JSON Web Token (JWT) and the core claims registered in the IANA
    JSON Web Token Claims registry.
    """
    __module__: str = 'aegisx.ext.jwt'
    __typ__: ClassVar[str] = 'application/jwt'
    model_config = {'extra': 'allow'}

    iss: StringOrURI | None = None
    aud: AudienceSet = AudienceSet()
    sub: StringOrURI | None = None
    exp: NumericDate | None = None
    nbf: NumericDate | None = None
    iat: NumericDate | None = None
    jti: StringOrURI | None = None

    @property
    def claims(self):
        """A mapping holding the non-standard claims specified by the JSON Web Token."""
        return self.model_extra or {}

    @pydantic.model_validator(mode='after')
    def _validate_profile(
        self,
        info: pydantic.ValidationInfo['TokenValidationContext']
    ) -> Self:
        context = info.context
        if context.must_validate():
            context.validate_claims(self)
        return self

    def dumps(self):
        return self.model_dump_json(
            by_alias=True,
            exclude_computed_fields=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def encode(self, b64: bool = True) -> bytes:
        """Encodes the JSONWebToken to a byte-sequence.
        
        The ``b64`` parameter indicates if the output must be base64-urlencoded.
        If ``b64=False``, then the UTF-8 encoded JSON representation of the
        JSON Web Token is returned.
        """
        return b64encode(self.dumps()) if b64 else str.encode(self.dumps(), 'utf-8')