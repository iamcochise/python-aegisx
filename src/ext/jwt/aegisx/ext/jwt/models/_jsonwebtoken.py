import datetime
from typing import Union
from typing import TYPE_CHECKING

import pydantic
from libcanonical.types import NumericDate
from libcanonical.utils.encoding import b64encode

from aegisx.ext.jwt.types import AudienceSet
from aegisx.ext.jwt.types import StringOrURI
if TYPE_CHECKING:
    from ._jsonwebtokenvalidationpolicy import JSONWebTokenValidationPolicy


class JSONWebToken(pydantic.BaseModel):
    """Represents a JSON Web Token (JWT) and the core claims registered in the IANA
    JSON Web Token Claims registry.
    """
    __module__: str = 'aegisx.ext.jwt'
    model_config = {'extra': 'allow'}

    iss: StringOrURI | None = None
    aud: AudienceSet = AudienceSet()
    sub: StringOrURI | None = None
    exp: NumericDate | None = None
    nbf: NumericDate | None = None
    iat: NumericDate | None = None
    jti: StringOrURI | None = None

    @pydantic.model_validator(mode='after')
    def validate_policy(
        self,
        info: pydantic.ValidationInfo[Union['JSONWebTokenValidationPolicy', None]]
    ):
        policy = info.context
        if policy is not None:
            policy.enforce(self)
        return self


    @pydantic.field_validator('aud', mode='after')
    @classmethod
    def _validate_aud(
        cls,
        v: AudienceSet,
        info: pydantic.ValidationInfo['JSONWebTokenValidationPolicy']
    ):
        policy = info.context
        if policy.action == 'use'\
        and policy.audience is not None\
        and not (v <= policy.audience or not v):
            raise ValueError(f'Unacceptable audience: {repr(set(v))}')
        return v

    @pydantic.field_validator('exp', mode='after')
    @classmethod
    def _validate_exp(cls, v: datetime.datetime | None):
        if v is not None:
            now = datetime.datetime.now(tz=datetime.timezone.utc)
            if v <= now:
                raise ValueError("This JSON Web Token (JWT) is expired.")
        return v

    @pydantic.field_validator('iss', mode='after')
    @classmethod
    def _validate_iss(
        cls,
        v: str | None,
        info: pydantic.ValidationInfo['JSONWebTokenValidationPolicy']
    ):
        policy = info.context
        if policy.action == 'use'\
        and policy.issuers is not None\
        and v not in policy.issuers:
            raise ValueError(f'Unacceptable issuer: {v}')
        return v

    @pydantic.field_validator('nbf', mode='after')
    @classmethod
    def _validate_nbf(
        cls,
        v: datetime.datetime | None,
        info: pydantic.ValidationInfo['JSONWebTokenValidationPolicy']
    ):
        policy = info.context
        if v is not None:
            if v > policy.now and policy.action == 'use':
                raise ValueError(
                    "This JSON Web Token (JWT) can not be used prior "
                    f"to {v.isoformat()}."
                )
        return v

    def dumps(self):
        return self.model_dump_json(
            by_alias=True,
            exclude_computed_fields=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def encode(self, b64: bool = True) -> bytes:
        return b64encode(self.dumps()) if b64 else str.encode(self.dumps(), 'utf-8')

    def serialize(self) -> bytes:
        # TODO: Remove this.
        return self.encode()