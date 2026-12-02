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

    required: set[str] | None = pydantic.Field(
        default=None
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
        if self.required:
            fields_provided: set[str] = set(subject.model_fields_set)
            fields_missing = fields_provided - self.required
            if fields_missing:
                raise ValueError(
                    f"Missing required claims: {', '.join(sorted(fields_missing))}"
                )