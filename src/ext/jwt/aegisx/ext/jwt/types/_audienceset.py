from typing import Any
from typing import Iterable
from typing import Self

import pydantic
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler

from ._stringoruri import StringOrURI


class AudienceSet(set[StringOrURI]):
    adapter: pydantic.TypeAdapter[StringOrURI] = pydantic.TypeAdapter(StringOrURI)

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.union_schema([
                core_schema.no_info_after_validator_function(
                    cls.validate,
                    schema=core_schema.list_schema()
                ),
                core_schema.no_info_after_validator_function(
                    cls.fromstring,
                    schema=core_schema.str_schema()
                )
            ]),
            python_schema=core_schema.union_schema([
                core_schema.chain_schema([
                    core_schema.no_info_after_validator_function(
                        cls.fromstring,
                        schema=core_schema.str_schema()
                    )
                ]),
                core_schema.chain_schema([
                    core_schema.no_info_after_validator_function(
                        cls.validate,
                        schema=core_schema.union_schema([
                            core_schema.is_instance_schema(list),
                            core_schema.is_instance_schema(set)
                        ])
                    )
                ])
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(cls.serialize)
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(
            core_schema.union_schema([
                core_schema.list_schema(
                    items_schema=core_schema.str_schema()
                ),
                core_schema.str_schema()
            ])
        )

    @classmethod
    def validate(cls, v: Iterable[StringOrURI]) -> Self:
        """Validate each item in ``v`` as a :class:`aegisx.ext.jwt.types.StringOrURI`
        and return an :class:`AudienceSet`."""
        return cls([cls.adapter.validate_python(x) for x in v])

    @classmethod
    def fromstring(cls, v: str) -> Self:
        """Create a single-member :class:`~aegisx.ext.jwt.types.AudienceSet` from
        a string or URI.
        """
        return cls.validate([v])

    def serialize(self) -> str | list[str]:
        """Serialize as a single string when one member is present, otherwise a sorted list."""
        members = list(sorted(self))
        if len(members) == 1:
            return members[0]
        return members