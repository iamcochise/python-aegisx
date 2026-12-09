import base64
from typing import Any
from typing import Self

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler


class X509Certificate:
    """Represents a syntactically valid X.509 certificate. See also
    :class:`cryptography.x509.Certificate`.
    """
    _crt: x509.Certificate

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_plain_validator_function(
                cls.fromstring,
                json_schema_input_schema=core_schema.str_schema()
            ),
            serialization=core_schema.plain_serializer_function_ser_schema(str),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.chain_schema([
                    core_schema.is_instance_schema(x509.Certificate),
                    core_schema.no_info_plain_validator_function(cls)
                ]),
                core_schema.chain_schema([
                    core_schema.union_schema([
                        core_schema.is_instance_schema(str),
                        core_schema.is_instance_schema(bytes),
                    ]),
                    core_schema.no_info_plain_validator_function(cls.fromstring)
                ])
            ])
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        return handler(core_schema.str_schema())

    @classmethod
    def fromder(cls, v: bytes) -> Self:
        try:
            crt = x509.load_der_x509_certificate(v)
        except ValueError:
            raise ValueError("Input stream is not an X.509 certificate.")
        return cls(crt)

    @classmethod
    def fromstring(cls, v: str) -> Self:
        """Receives the DER-encoded certificate as base64-string ``v``."""
        if isinstance(v, bytes):
            v = v.decode()

        # TODO: Not quite robust.
        if v.startswith('-----BEGIN CERTIFICATE-----'):
            v = v.replace('-----BEGIN CERTIFICATE-----', '')\
                .replace('-----END CERTIFICATE-----', '')
        try:
            der = base64.b64decode(v)
        except ValueError:
            raise ValueError("Invalid Base64 encoding.")
        return cls.fromder(der)

    def __init__(self, crt: x509.Certificate):
        self._crt = crt

    def __bytes__(self) -> bytes:
        return base64.b64encode(self._crt.public_bytes(Encoding.DER))

    def __str__(self) -> str:
        return bytes(self).decode('ascii')

    def __repr__(self) -> str:
        return f"<X509Certificate: '{self._crt.subject.rfc4514_string()}'>"