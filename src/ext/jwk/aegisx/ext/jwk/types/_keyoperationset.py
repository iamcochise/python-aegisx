import collections.abc
import re
from typing import Any
from typing import ClassVar
from typing import Iterable
from typing import Literal

import pydantic
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler

from ._keyoperationtype import KeyOperationType


__all__: list[str] = [
    'KeyOperationSet'
]

KEY_OPERATIONS = [
    {'sign', 'verify'},
    {'wrapKey', 'unwrapKey'},
    {'encrypt', 'decrypt'},
    {'deriveBits'},
    {'deriveKey'}
]


class KeyOperationSet(set[KeyOperationType]):
    __module__: str = 'aegisx.ext.jose.types'
    __public_operations__: ClassVar[set[str]] = {
        'verify',
        'encrypt',
        'wrapKey'
    }
    adapter: pydantic.TypeAdapter[KeyOperationType] = pydantic.TypeAdapter(KeyOperationType)
    use: Literal['sig', 'enc', None]

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_plain_validator_function(cls.fromstring),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.no_info_plain_validator_function(cls.fromiterable)
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(str)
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
        """Validate an iterable of key operations and return a KeyOperationSet."""
        if not isinstance(v, collections.abc.Iterable):
            raise TypeError(f'Can not create KeyOperationSet from non-iterable {repr(v)}')
        instance = cls(set(map(cls.adapter.validate_python, v))) # type: ignore
        if not any(instance <= group for group in KEY_OPERATIONS):
            raise ValueError(f"Incompatible key operations in {{{str.join(', ', sorted(instance))}}}")
        return instance

    @classmethod
    def fromstring(cls, v: str):
        """Parse a whitespace-separated string of key operations into a set."""
        return set(filter(bool, {str.strip(x) for x in re.split(r'\s+', v)}))

    def __init__(self, *args: Any, **kwargs: Any):
        self.use = None
        super().__init__(*args, **kwargs)
        if self & {'sign', 'verify'}:
            self.use = 'sig'
        if self & {'wrapKey', 'unwrapKey', 'encrypt', 'decrypt'}:
            self.use = 'enc'

    def public(self) -> 'KeyOperationSet':
        """Return a KeyOperationSet containing only operations valid for public keys."""
        return KeyOperationSet({x for x in self if x in self.__public_operations__})

    def __str__(self):
        return ' '.join(sorted(self)) # type: ignore

    def __repr__(self):
        return repr(set(sorted(self)))