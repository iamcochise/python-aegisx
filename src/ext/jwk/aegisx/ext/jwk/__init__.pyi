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
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...

@overload
def ec(
    crv: str = 'P-256',
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...


@overload
def ec(
    crv: str = 'P-256',
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> models.JSONWebKey: ...

@overload
def rsa(
    length: RSAKeyLength = 2048,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[models.JSONWebKey]: ...