from typing import Any
from typing import ClassVar
from typing import Literal
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives import hashes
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
    __public_key_ops__: ClassVar[set[str]]
    __usage__: ClassVar[str]
    key_management_mode: Literal[
        'KEY_ENCRYPTION',
        'KEY_WRAPPING',
        'KEY_AGREEMENT',
        'DIRECT_KEY_AGREEMENT',
        'DIRECT'
    ]

    @staticmethod
    def default(k: 'JSONWebKey') -> 'JSONWebAlgorithm':
        raise NotImplementedError

    @staticmethod
    def get(name: str):
        alg = get_algorithm(name)
        if alg is None:
            raise ValueError(f"Unsupported algorithm: {name}")
        return alg

    @property
    def name(self):
        return self._name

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

    def __init__(
        self,
        name: str,
        oid: str | None = None,
        digestmod: Algorithm.DigestAlgorithmLiteral = 'none'
    ):
        super().__init__(digestmod=digestmod)
        self._oid = oid
        self._name = name
        register(self)

    def allows_op(self, op: str):
        """Return ``True`` if the algorithm allows the specified operation `op`."""
        return op in self.get_key_ops()

    def get_key_ops(self):
        return self.get_private_key_ops() | self.get_public_key_ops()

    def get_oid(self) -> str | None:
        return self._oid

    def get_private_key_ops(self):
        return self.__private_key_ops__

    def get_public_key_ops(self):
        return self.__public_key_ops__

    def hasher(self) -> hashes.Hash:
        raise NotImplementedError

    def is_compatible(self, k: 'JSONWebKey'):
        """Return ``True`` if the :class:`JSONWebAlgorithm` is technically compatible
        with the given key (this does not validate the ``key_ops`` and ``use`` claims).
        """
        return all([
            k.kty in self.__key_types__,
            any([
                k.alg is None,
                str(k.alg) == self.name
            ]),
            
        ])

    def update_key(self, k: 'JSONWebKey'):
        self.validate_key(k)
        k.root.use = self.__usage__ # type: ignore
        if not k.is_symmetric():
            match k.is_private():
                case True:
                    k.root.key_ops = self.get_private_key_ops() # type: ignore
                case False:
                    k.root.key_ops = self.get_public_key_ops() # type: ignore
        elif k.is_symmetric():
            k.root.key_ops = self.get_key_ops() # type: ignore

    def validate_key(self, k: 'JSONWebKey'):
        """Validates that the claims specified on the key are compatible with this
        algorithm.
        """
        pass

    def validate_op(self, k: 'JSONWebKey', op: KeyOperationType | None = None):
        if k.kty not in self.__key_types__:
            raise ValueError(f'Algorithm {self} does not support keys of type {k.kty}')
        if op is not None and not self.allows_op(op):
            raise ValueError(f'Algorithm {self} does not allow the "{op}" operation.')
        if k.use and k.use not in self.__usage__:
            raise ValueError(f'Algorithm {self} does not allow "{k.use}" use.')

    def __str__(self):
        return self.name

    def __repr__(self):
        return repr(self.name)

    def can_encrypt_multiple(self) -> bool:
        return True


# TODO: This will all the base classes for all JSONWebAlgorithm implementations.



class KeyWrappingAlgorithm(JSONWebAlgorithm):
    pass


class KeyAgreementWithWrappingAlgorithm(JSONWebAlgorithm):
    pass


class DirectEncryptionAlgorithm(JSONWebAlgorithm):

    def can_encrypt_multiple(self) -> bool:
        return False


class HybridPublicKeyIntegratedEncryption(JSONWebAlgorithm):

    def can_encrypt_multiple(self) -> bool:
        return False


class HybridPublicKeyKeyEncryption(JSONWebAlgorithm):
    pass