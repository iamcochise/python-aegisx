import base64
import functools
import hashlib
from typing import Any
from typing import Self

import pydantic_core
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler


class X509Certificate:
    """Represents a syntactically valid :rfc:`5280` X.509 certificate. See also
    :class:`cryptography.x509.Certificate`.
    """
    _crt: x509.Certificate

    @functools.cached_property
    def der(self) -> bytes:
        return self._crt.public_bytes(Encoding.DER)

    @functools.cached_property
    def email(self) -> str | None:
        v = None
        try:
            san = self._crt.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for name in san.value:
                if not isinstance(name, x509.RFC822Name):
                    continue
                v = name.value
                break
        except x509.ExtensionNotFound:
            pass
        if v is None:
            # Not present, attempt subject name.
            attrs = self._crt.subject.get_attributes_for_oid(x509.NameOID.EMAIL_ADDRESS)
            if attrs:
                assert isinstance(attrs[0].value, str)
                v = attrs[0].value
        return v

    @property
    def impl(self):
        return self._crt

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
            raise pydantic_core.PydanticCustomError(
                'x509_invalid_certificate',
                "Not a valid X.509 certificate."
            )
        return cls(crt)

    @classmethod
    def fromstring(cls, v: str) -> Self:
        """Receives the DER-encoded certificate as base64-string ``v``."""
        if isinstance(v, bytes):
            #: TODO: This raises an uncaught value error if the string is
            #: not a PEM-encoded certificate and not decodable.
            v = v.decode()

        # TODO: Not quite robust.
        if v.startswith('-----BEGIN CERTIFICATE-----'):
            v = v.replace('-----BEGIN CERTIFICATE-----', '')\
                .replace('-----END CERTIFICATE-----', '')
        try:
            der = base64.b64decode(v)
        except ValueError:
            raise pydantic_core.PydanticCustomError(
                'x509_invalid_certificate',
                "Invalid DER-encoding for X.509 certificate."
            )
        return cls.fromder(der)

    def __init__(self, crt: x509.Certificate):
        self._crt = crt

    def thumbprint(self, digestmod: str) -> bytes:
        return hashlib.new(digestmod, self.der).digest()

    def public_key(self):
        return self._crt.public_key()

    def __bytes__(self) -> bytes:
        return base64.b64encode(self._crt.public_bytes(Encoding.DER))

    def __str__(self) -> str:
        return bytes(self).decode('ascii')

    def __repr__(self) -> str:
        return f"<X509Certificate: '{self._crt.subject.rfc4514_string()}'>"