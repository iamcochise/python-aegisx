import collections.abc
import re
from typing import Any
from typing import ClassVar
from typing import Iterable

import pydantic
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler

from ._keyoperationtype import KeyOperationType


__all__: list[str] = [
    'KeyOperationSet'
]


class KeyOperationSet(set[KeyOperationType]):
    __module__: str = 'aegisx.ext.jose.types'
    __public_operations__: ClassVar[set[str]] = {
        'verify',
        'encrypt',
        'wrapKey',
    }
    adapter: pydantic.TypeAdapter[KeyOperationType] = pydantic.TypeAdapter(KeyOperationType)

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_plain_validator_function(cls.fromstring),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.no_info_plain_validator_function(cls.fromiterable)
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(str),
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(core_schema.str_schema())

    @classmethod
    def fromiterable(cls, v: Iterable[str] | None):
        if not isinstance(v, collections.abc.Iterable):
            raise TypeError('Can not create KeyOperationSet from non-iterable.')
        return cls(set(map(cls.adapter.validate_python, v))) # type: ignore

    @classmethod
    def fromstring(cls, v: str):
        return set(filter(bool, {str.strip(x) for x in re.split(r'\s+', v)}))

    def public(self) -> 'KeyOperationSet':
        return KeyOperationSet({x for x in self if x in self.__public_operations__})

    def __str__(self):
        return ' '.join(sorted(self)) # type: ignore