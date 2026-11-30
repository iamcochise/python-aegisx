from typing import Any
from typing import Self
from typing import cast

from cryptography import x509
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler
from pyasn1.codec.der.decoder import decode
from pyasn1_modules import rfc2459


class X500Name(x509.Name):

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_plain_validator_function(cls.from_rfc4514_string),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.chain_schema([
                    core_schema.is_instance_schema(str),
                    core_schema.no_info_plain_validator_function(cls.from_rfc4514_string)
                ]),
                core_schema.chain_schema([
                    core_schema.is_instance_schema(rfc2459.Name),
                    core_schema.no_info_plain_validator_function(cls.fromasn)
                ])
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(cls.rfc4514_string)
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        schema = handler(core_schema.str_schema())
        schema.update({
            'title': 'X.500 Distinguished Name',
            'description': (
                'An X.500 Distinguished Name (DN) is a unique, hierarchical "d'
                'igital address" that identifies a specific person, device, or'
                ' organization within a computer network or security certificate'
            )
        })
        return schema

    @classmethod
    def fromasn(cls, v: rfc2459.Name) -> Self:
        names: list[x509.RelativeDistinguishedName] = []
        for rdn in list(v[0]): # type: ignore
            attrs: list[x509.NameAttribute[str | bytes]] = []
            for attr in rdn:  # type: ignore
                value, _ = cast(tuple[Any, Any], decode(attr['value']))  # type: ignore
                attrs.append(
                    x509.NameAttribute(
                        oid=x509.ObjectIdentifier(str(attr['type'])),  # type: ignore
                        value=str(value) # type: ignore
                    )
                )
            else:
                names.append(x509.RelativeDistinguishedName(attrs))
        return cls(names)

    def __repr__(self) -> str:
        return repr(str(self))

    def __str__(self):
        return self.rfc4514_string()