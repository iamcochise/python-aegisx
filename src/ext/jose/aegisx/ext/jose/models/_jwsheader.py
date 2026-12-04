import pydantic

from ._joseheader import JOSEHeader


class JWSHeader(JOSEHeader):
    b64: bool | None = pydantic.Field(
        default=None
    )

    @pydantic.model_validator(mode='after')
    def validate_claims(self):
        if 'b64' in self.model_fields_set\
        and (not self.crit or 'b64' not in self.crit):
            raise ValueError(
                "When the'b64' claim is specified, it must "
                "be listed as critical."
            )
        return self