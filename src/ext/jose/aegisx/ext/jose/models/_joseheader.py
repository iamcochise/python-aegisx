from typing import Any
from typing import ClassVar

import pydantic
from libcanonical.types import Base64
from libcanonical.types import HTTPSResourceLocator
from libcanonical.utils.encoding import b64encode

from aegisx.types import X509Certificate
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKey


class JOSEHeader(pydantic.BaseModel):
    model_config = {'extra': 'allow'}
    __parameters__ = {
        'alg','jku','jwk','kid','x5u','x5c','x5t','x5t#S256','typ','cty','crit',
    }

    alg: JSONWebAlgorithm | None = pydantic.Field(
        default=None
    )

    jku: HTTPSResourceLocator | None = pydantic.Field(
        default=None
    )

    jwk: JSONWebKey | None = pydantic.Field(
        default=None
    )

    kid: str | None = pydantic.Field(
        default=None
    )

    x5u: HTTPSResourceLocator | None = pydantic.Field(
        default=None
    )

    x5c: list[X509Certificate] | None = pydantic.Field(
        default=None
    )

    x5t: Base64 | None = pydantic.Field(
        default=None,
        max_length=20,
        min_length=20
    )

    x5t_s256: Base64 | None = pydantic.Field(
        default=None,
        max_length=32,
        min_length=32,
        alias='x5t#S256'
    )

    typ: str | None = pydantic.Field(
        default=None
    )

    cty: str | None = pydantic.Field(
        default=None
    )

    crit: set[str] | None = pydantic.Field(
        default=None
    )

    @property
    def claims_set(self) -> set[str]:
        """Return the set of explicitly provided header parameter names (using aliases)."""
        fields = type(self).model_fields
        params: set[str] = set(self.model_fields_set | (self.model_extra or {}).keys())
        return {
            (fields[x].alias or x)
            if x in fields
            else x
            for x in params
        }

    @pydantic.field_serializer('crit', when_used='always')
    def serialize_crit(self, crit: set[str] | None):
        """Serialize ``crit`` as a sorted list of parameter names."""
        if crit is None and not self.claims_set:
            return None
        return list(sorted((crit or set()) | (self.claims_set - self.__parameters__)))

    @pydantic.model_validator(mode='after')
    def validate_critical_claims(self):
        """Validate that all parameters listed in ``crit`` are set on the header."""
        if self.crit is not None and not self.crit:
            # 4.1.11 Producers MUST NOT use the empty list "[]" as the "crit" value.
            raise ValueError(
                'The "crit" header parameter must not be an empty list.'
            )
            #raise ValueError(
            #    'The "crit" claim in a JOSE header must not contain standard '
            #    'claims.'
            #)
        if self.crit and (unsupported := (self.crit - self.claims_set)):
            raise ValueError(f'Unsupported header parameter(s): {', '.join(sorted(unsupported))}')
        if self.model_extra and not self.crit:
            raise ValueError(
                'Additional parameters must be listed in the "crit" header parameter.'
            )

        if self.crit and bool(self.crit & self.__parameters__):
            raise ValueError(
                'The "crit" header parameter must not contain any header parameter from the '
                'JOSE core standards.'
            )
        return self

    def has(self, name: str):
        return any([
            name in self.model_fields_set,
            name in (self.model_extra or {})
        ])

    def is_disjoint(self, header: 'JOSEHeader'):
        """Return ``True`` if this header and ``header`` share no explicitly set fields."""
        return self.model_fields_set.isdisjoint(header.model_fields_set)

    def encode(self) -> bytes:
        """Serialize explicitly set header parameters to Base64-encoded UTF-8 JSON bytes."""
        return b64encode(
            self.model_dump_json(
                by_alias=True,
                exclude_computed_fields=True,
                exclude_unset=True,
                exclude_none=True
            ),
            encoder=bytes,
            encoding='utf-8'
        )
