import collections.abc
from typing import Any
from typing import ClassVar
from typing import Iterable
from typing import Literal
from typing import Self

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
    __module__: str = 'aegisx.ext.jwk.types'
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
            json_schema=core_schema.with_info_after_validator_function(
                cls.validate_ops,
                schema=core_schema.no_info_plain_validator_function(cls.fromiterable)
            ),
            python_schema=core_schema.union_schema([
                core_schema.with_info_after_validator_function(
                    cls.validate_ops,
                    schema=core_schema.is_instance_schema(cls)
                ),
                core_schema.with_info_after_validator_function(
                    cls.validate_ops,
                    schema=core_schema.no_info_plain_validator_function(cls.fromiterable)
                ),
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(lambda x: list(sorted(x)))
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(core_schema.list_schema())

    @classmethod
    def fromiterable(cls, v: Iterable[str] | None):
        """Validate an iterable of key operations and return a KeyOperationSet."""
        if isinstance(v, cls):
            return v
        if not isinstance(v, collections.abc.Iterable) or isinstance(v, (bytes, str)): # type: ignore
            raise ValueError(f'Can not create KeyOperationSet from {repr(v)}')
        return cls(set(map(cls.adapter.validate_python, v))) # type: ignore

    @classmethod
    def validate_ops(cls, v: Self, info: core_schema.ValidationInfo):
        """Validate that the key operations belong to a compatible group unless in ``lax`` mode."""
        if (info.context or {}).get('mode', None) != 'lax': # type: ignore
            if not any(v <= group for group in KEY_OPERATIONS):
                raise ValueError(f"Incompatible key operations in {{{str.join(', ', sorted(v))}}}")
        return v

    def __init__(self, *args: Any, **kwargs: Any):
        self.use = None
        super().__init__(*args, **kwargs)
        if self & {'sign', 'verify'}:
            self.use = 'sig'
        if self & {'wrapKey', 'unwrapKey', 'encrypt', 'decrypt'}:
            self.use = 'enc' if not self.use else None
        if self & {'deriveBits', 'deriveKey'}:
            self.use = None

    def public(self) -> Self:
        """Return a KeyOperationSet containing only operations valid for public keys."""
        return type(self)({x for x in self if x in self.__public_operations__})

    def __repr__(self):
        return repr(set(self))