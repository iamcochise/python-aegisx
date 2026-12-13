from typing import Any
from typing import ClassVar
from typing import Self

import pydantic
from libcanonical.types import Base64
from libcanonical.types import HTTPSResourceLocator
from libcanonical.utils.encoding import b64decode_json
from libcanonical.utils.encoding import b64encode

from aegisx.types import X509Certificate
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKey
from aegisx.ext.jose.types import JOSEMediaType
from ._josevalidationcontext import JOSEValidationContext
from ._nullvalidationcontext import NullValidationContext


class JOSEHeader(pydantic.BaseModel):
    model_config = {'extra': 'allow'}
    __protected__: ClassVar[bool] = True
    __parameters__: ClassVar[set[str]] = {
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

    typ: JOSEMediaType | None = pydantic.Field(
        default=None
    )

    cty: JOSEMediaType | None = pydantic.Field(
        default=None
    )

    crit: set[str] | None = pydantic.Field(
        default=None
    )

    _encoded: bytes | None = pydantic.PrivateAttr(
        default=None
    )

    @property
    def claims_set(self) -> set[str]:
        """Return the set of explicitly provided header parameter names (using aliases)."""
        fields = type(self).model_fields
        params: set[str] = set(self.model_fields_set | (self.model_extra or {}).keys())\
            - set(self.__private_attributes__)
        return {
            (fields[x].alias or x)
            if x in fields
            else x
            for x in params
        }

    @property
    def raw(self):
        return self._encoded

    @classmethod
    def new(cls, params: dict[str, Any]) -> Self:
        return cls.model_validate(params, context=NullValidationContext())

    @pydantic.field_serializer('crit', when_used='unless-none')
    def _serialize_crit(self, crit: set[str]):
        """Serialize ``crit`` as a sorted list of parameter names."""
        return list(sorted((crit or set()) | (self.claims_set - self.__parameters__)))

    @pydantic.model_validator(mode='wrap')
    @classmethod
    def _decode_token(
        cls,
        v: Any,
        handler: pydantic.ModelWrapValidatorHandler[Self]
    ) -> Any:
        raw = None
        if isinstance(v, (str, bytes)):
            raw = v if isinstance(v, bytes) else v.encode()
            v = b64decode_json(v)
        self = handler(v)
        self._encoded = raw
        return self

    @pydantic.model_validator(mode='after')
    def validate_critical_claims(
        self,
        info: pydantic.ValidationInfo[JOSEValidationContext]
    ):
        """Validate that all parameters listed in ``crit`` are set on the header."""
        if not self.__protected__:
            if 'crit' in self.claims_set:
                raise ValueError('The "crit" header parameter must be integrity protected.')
            return self

        ctx = info.context or JOSEValidationContext()

        # If we are instantiating a subclass, add the fields to the crit
        # value.
        if not ctx.must_validate() and (private := self.claims_set - self.__parameters__):
            self.crit = (self.crit or set()) | private

        if self.crit is not None and not self.crit:
            # 4.1.11 Producers MUST NOT use the empty list "[]" as the "crit" value.
            raise ValueError(
                'The "crit" header parameter must not be an empty list.'
            )
        if self.crit and bool(self.crit & self.__parameters__):
            raise ValueError(
                'The "crit" claim in a JOSE header must not contain standard '
                'claims.'
            )
        if self.crit and (unsupported := (self.crit - self.claims_set)):
            raise ValueError(f'Unsupported header parameter(s): {', '.join(sorted(unsupported))}')

        if private := (self.claims_set - self.__parameters__):
            if not self.crit or private > self.crit:
                raise ValueError(
                    'Non-standard parameters must be listed in the '
                    '"crit" header parameter.'
                )

        return self

    def dump(self):
        return self.model_dump(
            by_alias=True,
            exclude_defaults=True,
            exclude_none=True,
            exclude_unset=True
        )

    def encode(self) -> bytes:
        """Serialize explicitly set header parameters to Base64-encoded UTF-8 JSON bytes."""
        return self.raw or b64encode(
            self.model_dump_json(
                by_alias=True,
                exclude_computed_fields=True,
                exclude_unset=True,
                exclude_none=True,
            ),
            encoder=bytes,
            encoding='utf-8'
        )

    def has(self, name: str):
        return any([
            name in self.model_fields_set,
            name in (self.model_extra or {})
        ])

    def is_disjoint(self, header: 'JOSEHeader'):
        """Return ``True`` if this header and ``header`` share no explicitly set fields."""
        return self.model_fields_set.isdisjoint(header.model_fields_set)

    def model_post_init(self, context: JOSEValidationContext) -> None:
        super().model_post_init(context)