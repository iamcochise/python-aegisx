import datetime
from typing import Literal
from typing import TYPE_CHECKING

import pydantic

if TYPE_CHECKING:
    from ._jsonwebtoken import JSONWebToken


class JSONWebTokenValidationPolicy(pydantic.BaseModel):
    __module__: str = 'aegisx.ext.jwt'
    mode: Literal['strict', 'lax', 'none'] = pydantic.Field(
        default='strict'
    )

    extra: Literal['allow', 'forbid', 'ignore'] = pydantic.Field(
        default='forbid'
    )

    action: Literal['create', 'use', 'inspect'] = pydantic.Field(
        default='use'
    )

    audience: set[str] | None = pydantic.Field(
        default=None
    )

    issuers: set[str] | None = pydantic.Field(
        default=None
    )

    max_age: int | None = pydantic.Field(
        default=None
    )

    now: datetime.datetime = pydantic.Field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )

    def enforce(self, subject: 'JSONWebToken'):
        pass