from typing import Any
from typing import Self
from typing import TypeVar

from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler
from libcanonical.utils.encoding import b64decode
from libcanonical.utils.encoding import b64encode


T = TypeVar('T', bound=str, default=str)


# See https://www.ietf.org/archive/id/draft-seantek-certspec-04.txt
# TODO: This only supports, SHA-1, SHA-256, SHA-384 and SHA-512 for now.
class CertificateURN(str):
    __supported_oids__: dict[str, str] = {
        '1.3.14.3.2.26'             : 'sha1',
        '2.16.840.1.101.3.4.2.1'    : 'sha256',
        '2.16.840.1.101.3.4.2.2'    : 'sha384',
        '2.16.840.1.101.3.4.2.3'    : 'sha512',
    }
    _alg: str
    _digest: bytes

    @property
    def alg(self) -> str:
        return self._alg

    @property
    def digest(self):
        return self._digest

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_plain_validator_function(cls.fromurn),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.chain_schema([
                    core_schema.is_instance_schema(str),
                    core_schema.no_info_plain_validator_function(cls.fromurn)
                ]),
                core_schema.chain_schema([
                    core_schema.is_instance_schema(tuple),
                    core_schema.no_info_plain_validator_function(cls.fromtuple)
                ])
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(str)
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        schema = handler(core_schema.str_schema())
        schema.update({
            'title': "Certificate URN"
        })
        return schema

    @classmethod
    def fromurn(cls: type[Self], urn: str) -> Self:
        if not str.startswith(urn, 'urn:cert'):
            raise ValueError("Not a certificate URN.")
        *_, alg, digest = str.rsplit(urn, ':', maxsplit=2)
        alg = str.lower(alg).replace('-', '')

        if alg not in {'sha1', 'sha256', 'sha384', 'sha512'}:
            raise ValueError(f"Unsupported algorithm: {alg}")

        return cls(alg, b64decode(digest))

    @classmethod
    def fromoid(cls, oid: str, digest: bytes) -> Self:
        return cls.fromtuple((oid, digest))

    @classmethod
    def fromtuple(cls, v: tuple[str, bytes]) -> Self:
        try:
            oid, digest = v
        except ValueError:
            raise ValueError("Expecting a tuple of (OID, digest).")
        if oid not in cls.__supported_oids__:
            raise ValueError(f"Unsupported OID: {oid}")
        return cls(cls.__supported_oids__[oid], digest)

    def __new__(cls, alg: str, digest: bytes):
        self = super().__new__(cls, f'urn:cert:{alg}:{b64encode(digest, encoder=str)}')
        self._alg = alg
        self._digest = digest
        l = len(digest)
        err = False
        match alg:
            case 'sha1': err = l != 20
            case 'sha256': err = l != 32
            case 'sha384': err = l != 48
            case 'sha512': err = l != 64
            case _:
                raise NotImplementedError
        if err:
            raise ValueError(f"Invalid digest length for {alg}: {l}")
        return self

    def __repr__(self):
        return f"'urn:cert:{self._alg}:{b64encode(self.digest, encoder=str)}'"