from typing import Awaitable
from typing import Callable
from typing import Literal
from typing import overload

from . import models
from .builder import JSONWebKeyBuilder
from .types import RSAKeyLength


@overload
def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def ec(
    crv: str = 'P-256',
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def ec(
    crv: str = 'P-256',
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def symmetric(
    length: int,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def symmetric(
    length: int,
    use: Literal['sig', 'enc'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...