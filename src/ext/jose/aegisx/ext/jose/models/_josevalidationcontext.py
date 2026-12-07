from typing import Literal

import pydantic


class JOSEValidationContext(pydantic.BaseModel):
    action: Literal['create', 'use', 'inspect'] = pydantic.Field(
        default='use'
    )

    detached: bool = pydantic.Field(
        default=False
    )