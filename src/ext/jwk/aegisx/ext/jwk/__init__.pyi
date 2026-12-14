from typing import Any
from typing import Awaitable
from typing import Callable
from typing import Iterable
from typing import Literal
from typing import overload

from . import models
from .builder import JSONWebKeyBuilder
from .models import JSONWebKey
from .models import JSONWebKeySet
from .parser import KeyParser
from .types import ForbiddenKeyOperation
from .types import ForbiddenKeyUse
from .types import InvalidSignature
from .types import KeyOperationType
from .types import RSAKeyLength
from ._jsonwebkeysigner import JSONWebKeySigner
from ._jsonwebkeyverifier import JSONWebKeyVerifier


__all__: list[str] = [
    'ForbiddenKeyOperation',
    'ForbiddenKeyUse',
    'InvalidSignature',
    'JSONWebKey',
    'JSONWebKeySet',
    'JSONWebKeyBuilder',
    'JSONWebKeySigner',
    'JSONWebKeyVerifier',
    'KeyOperationType',
    'KeyParser',
    'dilithium',
    'ec',
    'models',
    'rsa',
    'symmetric',
    'types'
]


def parse(k: bytes | str | dict[str, Any], parser: KeyParser | None = None) -> JSONWebKey:
    ...


@overload
def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    sync: Literal[True] = True,
    alg: str | None = None,
) -> models.JSONWebKey: ...


@overload
def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def ec(
    crv: str = 'P-256',
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def ec(
    crv: str = 'P-256',
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def symmetric(
    length: int,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'encrypt', 'decrypt']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def symmetric(
    length: int,
    use: Literal['sig', 'enc'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'encrypt', 'decrypt']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', None]] | None = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify']] | None = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def hpke(
    alg: str,
    *,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    max_age: int | None = None,
    sync: Literal[True] = True,
) -> models.JSONWebKey: ...


@overload
def hpke(
    alg: str,
    *,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    max_age: int | None = None,
    sync: Literal[False],
) -> Awaitable[models.JSONWebKey]: ...