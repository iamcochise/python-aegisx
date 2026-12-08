from typing import Any
from typing import Self

import pydantic


class ClaimSpec(pydantic.BaseModel):
    """Specifies claims that should be present in a JWT and constrains
    the allowed values. Based on OpenID Connect Core 1.0 section 5.5.1
    """
    model_config = {'extra': 'forbid'}

    #: Indicates whether the claim being requested is an essential claim. If
    #: the value is ``True``, this indicates that the claim is essential
    #: and must be present in the JWT. If :attr:`essential` is ``False``,
    #: then the claim is optional.
    essential: bool = pydantic.Field(
        default=False
    )

    #: Specifies that the claim must hold one of the provided values.
    values: list[bool | int | str] | None = pydantic.Field(
        default=None,
        min_length=1
    )

    @pydantic.model_validator(mode='before')
    @classmethod
    def _validate(cls, values: dict[str, Any]) -> dict[str, Any] | Self:
        if set(values.keys()) >= {'value', 'values'}:
            raise ValueError('The attributes "value" and "values" are mutually exclusive')
        if (v := values.pop('value', None)) is not None:
            values['values'] = [v]
        return values

    @pydantic.model_serializer(mode='wrap')
    def _serialize(
        self,
        handler: pydantic.SerializerFunctionWrapHandler,
        _: pydantic.SerializationInfo
    ):
        obj = handler(self)
        if len(obj.get('values') or []) == 1:
            obj['value'] = obj.pop('values')[0]
        return obj