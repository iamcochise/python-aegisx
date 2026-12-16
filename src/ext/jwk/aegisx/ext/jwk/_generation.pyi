from typing import overload
from typing import Awaitable
from typing import Callable
from typing import Iterable
from typing import Literal

from .models import JSONWebKey
from .types import RSAKeyLength
from ._builder import JSONWebKeyBuilder


__all__: list[str] = [
    'dilithium',
    'ec',
    'hpke',
    'rsa',
    'symmetric',
]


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
) -> JSONWebKey: ...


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
) -> Awaitable[JSONWebKey]: ...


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
) -> Awaitable[JSONWebKey]: ...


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
) -> JSONWebKey: ...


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
) -> Awaitable[JSONWebKey]: ...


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
) -> JSONWebKey: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', None]] | None = None,
    max_age: int | None = None,
    *,
    sync: Literal[False]
) -> Awaitable[JSONWebKey]: ...


@overload
def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify']] | None = None,
    max_age: int | None = None,
    sync: Literal[True] = True
) -> JSONWebKey: ...


@overload
def hpke(
    alg: str,
    *,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    max_age: int | None = None,
    sync: Literal[True] = True,
) -> JSONWebKey: ...


@overload
def hpke(
    alg: str,
    *,
    builder: Callable[[], JSONWebKeyBuilder] = ...,
    kid: str | None = None,
    max_age: int | None = None,
    sync: Literal[False],
) -> Awaitable[JSONWebKey]: ...