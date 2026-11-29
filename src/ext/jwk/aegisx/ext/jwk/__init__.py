from typing import Awaitable
from typing import Callable
from typing import Literal

from .builder import JSONWebKeyBuilder
from .types import RSAKeyLength
from . import models
from . import types

__all__: list[str] = [
    'JSONWebKeyBuilder',
    'models',
    'types'
]


def rsa(
    length: RSAKeyLength = 2048,
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: bool = True
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
    """Generate an RSA JSON Web Key (JWK).

    :param length: Key size in bits for the RSA key pair. Defaults to ``2048``.
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param use: Optional intended public key use (``'sig'`` for signature
        or ``'enc'`` for encryption).
    :param key_ops: Optional intended key operation (``'sign'``, ``'verify'``,
        ``'unwrapKey'``, or ``'wrapKey'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until with the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.models.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    kb.rsa(length=length)\
        .use(use)\
        .kid(kid)\
        .max_age(max_age)\
        .with_key_ops(key_ops)
    return kb.build_sync() if sync else kb.build()

def ec(
    crv: str = 'P-256',
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Literal['sign', 'verify', 'unwrapKey', 'wrapKey', None] = None,
    max_age: int | None = None,
    sync: bool = True
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
    """Generate an Elliptic Curve JSON Web Key (JWK).

    :param crv: Specifies the curve and defaults to ``P-256``.
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param use: Optional intended public key use (``'sig'`` for signature
        or ``'enc'`` for encryption).
    :param key_ops: Optional intended key operation (``'sign'``, ``'verify'``,
        ``'unwrapKey'``, or ``'wrapKey'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until with the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.models.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    kb.ec(crv)\
        .use(use)\
        .kid(kid)\
        .max_age(max_age)\
        .with_key_ops(key_ops)
    return kb.build_sync() if sync else kb.build()