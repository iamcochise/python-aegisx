from typing import Any


from cryptography import x509
from pyasn1.type import univ
from pyasn1_modules import rfc2315
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler


class DigestAlgorithmIdentifier(str):
    __module__: str = 'aegisx.ext.tsa.types'
    _hash_oids: dict[str, str] = {
        'sha1'  : '1.3.14.3.2.26',
        'sha256': '2.16.840.1.101.3.4.2.1',
        'sha384': '2.16.840.1.101.3.4.2.2',
        'sha512': '2.16.840.1.101.3.4.2.3'
    }
    _hash_oids.update({y: x for x, y in _hash_oids.items()})

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.with_info_after_validator_function(
                cls.validate,
                schema=core_schema.str_schema()
            ),
            python_schema=core_schema.union_schema([
                core_schema.with_info_after_validator_function(
                    cls.validate,
                    schema=core_schema.is_instance_schema(cls)
                ),
                core_schema.with_info_after_validator_function(
                    cls.validate,
                    schema=core_schema.chain_schema([
                        core_schema.union_schema([
                            core_schema.is_instance_schema(univ.ObjectIdentifier),
                            core_schema.is_instance_schema(x509.ObjectIdentifier),
                            core_schema.is_instance_schema(rfc2315.DigestAlgorithmIdentifier),
                        ]),
                        core_schema.no_info_plain_validator_function(cls.fromoid),
                    ])
                ),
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
    def fromoid(cls, v: rfc2315.DigestAlgorithmIdentifier | univ.ObjectIdentifier | x509.ObjectIdentifier):
        if isinstance(v, x509.ObjectIdentifier):
            oid = v.dotted_string
        if isinstance(v, rfc2315.DigestAlgorithmIdentifier):
            v = str(v.getComponentByName('algorithm')) # type: ignore
            # TODO: This discards the parameters.
        oid = str(v)
        if oid not in cls._hash_oids:
            raise ValueError(f'Unknown OID: {repr(oid)}')
        return cls(cls._hash_oids[oid])

    @classmethod
    def validate(cls, v: str, info: core_schema.ValidationInfo):
        return v

    def __repr__(self):
        return f'<AlgorithmIdentifier: {self}>'