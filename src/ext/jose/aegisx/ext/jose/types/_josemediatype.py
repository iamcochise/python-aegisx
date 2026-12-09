from typing import Any
from typing import Self

from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler


VALID_TYPES = {
    'application',
    'audio',
    'example',
    'font',
    'haptics',
    'image',
    'message',
    'model',
    'text',
    'video',
}


class JOSEMediaType(str):

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_after_validator_function(
                cls.fromstring,
                schema=core_schema.str_schema(max_length=255)
            ),
            python_schema=core_schema.chain_schema([
                core_schema.str_schema(max_length=255),
                core_schema.no_info_plain_validator_function(cls.fromstring)
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(cls.serialize)
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(core_schema.str_schema(max_length=255))

    @classmethod
    def canonicalize(cls, v: str) -> str:
        """Normalize a media type to lowercase and prepend ``application/`` when no slash is present."""
        v = str.lower(v)
        if v.count('/') == 0:
            # RFC 7515 4.1.9-10: "A recipient using the media type
            # value MUST treat it as if "application/" were prepended
            # to any ["cty" or "typ"] value not containing a '/'."
            v = f'application/{v}'
        t, s = v.split('/', 1)
        if t not in VALID_TYPES or not s:
            return NotImplemented
        return v

    @classmethod
    def fromstring(cls, v: str) -> Self:
        """Parse and validate a media type string into a canonical :class:`JOSEMediaType`."""
        cleaned = cls.canonicalize(v)
        if cleaned == NotImplemented:
            raise ValueError(f'Invalid media type: {v}')
        return cls(cleaned)

    def serialize(self):
        """Serialize the media type, stripping the ``application/`` prefix when only one slash is present."""
        v = str.lower(self)
        if v.count('/') == 1:
            v = v.removeprefix('application/')
        return v

    def __eq__(self, value: object) -> bool:
        if not isinstance(value, str):
            return NotImplemented
        value = self.canonicalize(value)
        if value == NotImplemented:
            return False
        return str(self) == value

    def __hash__(self) -> int:
        return hash(str(self))