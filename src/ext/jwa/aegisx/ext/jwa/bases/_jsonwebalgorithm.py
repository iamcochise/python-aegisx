from typing import Any
from typing import ClassVar
from typing import Literal
from typing import TYPE_CHECKING

from pydantic_core import CoreSchema
from pydantic_core import core_schema
from pydantic.json_schema import JsonSchemaValue
from pydantic import GetJsonSchemaHandler

from aegisx.bases import Algorithm
from ..registry import get as get_algorithm
from ..registry import register
if TYPE_CHECKING:
    from aegisx.ext.jwk.models import JSONWebKey


# TODO: This is duplicated in aegisx.ext.jwk.
KeyOperationType = Literal[
    'sign',
    'verify',
    'encrypt',
    'decrypt',
    'wrapKey',
    'unwrapKey',
    'deriveKey',
    'deriveBits'
]


class JSONWebAlgorithm(Algorithm):
    """The base class for all JSON Web Algorithm (JWA) specifications."""
    __module__: str = 'aegisx.ext.jwa.bases'
    __algorithms__: ClassVar[set[str]]
    __key_types__: ClassVar[set[str]]
    __key_ops__: ClassVar[set[str]]
    __private_key_ops__: ClassVar[set[str]]
    __usage__: ClassVar[str]
    name: str

    @staticmethod
    def get(name: str):
        alg = get_algorithm(name)
        if alg is None:
            raise ValueError(f"Unsupported algorithm: {name}")
        return alg

    @classmethod
    def __get_pydantic_core_schema__(cls, *_: Any) -> CoreSchema:
        return core_schema.json_or_python_schema(
            json_schema=core_schema.no_info_after_validator_function(
                cls.get,
                schema=core_schema.str_schema()
            ),
            python_schema=core_schema.union_schema([
                core_schema.is_instance_schema(cls),
                core_schema.no_info_after_validator_function(
                    cls.get,
                    schema=core_schema.is_instance_schema(str)
                )
            ]),
            serialization=core_schema.plain_serializer_function_ser_schema(str),
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _: CoreSchema,
        handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        schema = handler(core_schema.str_schema())
        schema.update({
            'title': 'JSON Web Algorithm'
        })
        return schema

    def __init__(self, name:str):
        self.name = name
        assert hasattr(self, '__algorithms__')
        assert hasattr(self, '__key_types__')
        assert hasattr(self, '__key_ops__')
        assert hasattr(self, '__usage__')
        register(self)

    def can_sign(self) -> bool:
        return self.__usage__ == 'sig'

    def is_compatible(self, k: 'JSONWebKey'):
        """Return ``True`` if the :class:`JSONWebAlgorithm` is technically compatible
        with the given key (this does not validate the ``key_ops`` and ``use`` claims).
        """
        return all([
            k.kty in self.__key_types__,
            (k.alg and str(k.alg) in self.__algorithms__) or True
        ])

    def update_key(self, k: 'JSONWebKey'):
        self.validate_key(k)
        k.root.use = self.__usage__ # type: ignore
        if k.is_private() and not k.is_symmetric():
            k.root.key_ops = self.__private_key_ops__ # type: ignore
        elif k.is_symmetric():
            k.root.key_ops = self.__key_ops__ # type: ignore

    def validate_key(self, k: 'JSONWebKey'):
        """Validates that the claims specified on the key are compatible with this
        algorithm.
        """
        pass

    def validate_op(self, k: 'JSONWebKey', op: KeyOperationType | None = None):
        if k.kty not in self.__key_types__:
            raise ValueError(f'Algorithm {self} does not support keys of type {k.kty}')
        if op is not None and op not in self.__key_ops__:
            raise ValueError(f'Algorithm {self} does not allow the "{op}" operation.')
        if k.use and k.use not in self.__usage__:
            raise ValueError(f'Algorithm {self} does not allow "{k.use}" use.')

    def __str__(self):
        return self.name

    def __repr__(self):
        return repr(self.name)