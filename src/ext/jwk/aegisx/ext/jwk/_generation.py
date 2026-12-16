from typing import Awaitable
from typing import Callable
from typing import Iterable
from typing import Literal

from ._builder import JSONWebKeyBuilder
from .models import JSONWebKey
from .types import RSAKeyLength


__all__: list[str] = [
    'rsa',
    'ec',
    'dilithium',
    'symmetric',
    'hpke',
]


def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: bool = True
) -> JSONWebKey | Awaitable[JSONWebKey]:
    """Generate an RSA JSON Web Key (JWK).

    :param length: Key size in bits for the RSA key pair. Defaults to ``2048``.
    :param use: Optional intended public key use (``'sig'`` for signature
        or ``'enc'`` for encryption).
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param key_ops: Optional intended key operation (``'sign'``, ``'verify'``,
        ``'unwrapKey'``, or ``'wrapKey'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until which the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    return _generate(
        builder=kb.rsa(length=length),
        alg=alg,
        kid=kid,
        use=use,
        key_ops=key_ops,
        max_age=max_age,
        sync=sync
    )


def ec(
    crv: str = 'P-256',
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: bool = True
) -> JSONWebKey | Awaitable[JSONWebKey]:
    """Generate an Elliptic Curve JSON Web Key (JWK).

    :param crv: Specifies the curve and defaults to ``P-256``.
    :param use: Optional intended public key use (``'sig'`` for signature
        or ``'enc'`` for encryption).
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param key_ops: Optional intended key operation (``'sign'``, ``'verify'``,
        ``'unwrapKey'``, or ``'wrapKey'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until which the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    return _generate(
        builder=kb.ec(crv),
        alg=alg,
        kid=kid,
        use=use,
        key_ops=key_ops,
        max_age=max_age,
        sync=sync
    )

def symmetric(
    length: int,
    use: Literal['sig', 'enc'],
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'encrypt', 'decrypt', 'wrapKey', 'unwrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: bool = True
) -> JSONWebKey | Awaitable[JSONWebKey]:
    """Generate a symmetric JSON Web Key (JWK).

    :param length: specifies the key size in bits.
    :param use: Intended key use (``'sig'`` for signature
        or ``'enc'`` for encryption).
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param key_ops: Optional intended key operation (``'sign'``, ``'verify'``,
        ``encrypt``, ``decrypt``, ``'unwrapKey'``, or ``'wrapKey'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until which the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    return _generate(
        builder=kb.symmetric(length),
        alg=alg,
        kid=kid,
        use=use,
        key_ops=key_ops,
        max_age=max_age,
        sync=sync
    )


def dilithium(
    alg: Literal['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify']] | None = None,
    max_age: int | None = None,
    sync: bool = True
) -> JSONWebKey | Awaitable[JSONWebKey]:
    """Generate an ML-DSA JSON Web Key (JWK).

    :param alg: specifies the key type (one of ``ML-DSA-44``, ``ML-DSA-65`` or ``ML-DSA-87``).
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param key_ops: Optional intended key operation (``'sign'`` or ``'verify'``).
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until which the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    return _generate(
        builder=kb.dilithium(alg),
        kid=kid,
        key_ops=key_ops,
        max_age=max_age,
        sync=sync
    )


def hpke(
    alg: str,
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    max_age: int | None = None,
    *,
    sync: bool = True,
) -> JSONWebKey | Awaitable[JSONWebKey]:
    """Generate an ML-KEM JSON Web Key (JWK).

    :param p: specifies the parameter set.
    :param alg: specifies the algorithm to use with the key.
    :param builder: Optional factory callable returning a
        :class:`JSONWebKeyBuilder` instance. When ``None``,
        :class:`JSONWebKeyBuilder` is instantiated directly.
    :param kid: Optional key identifier (``kid``) to assign to the JWK.
    :param sync: Whether to build the key synchronously. If ``False``, an
        awaitable is returned instead.
    :param max_age: The maximum number of seconds until which the key expires.
    :return: The generated :class:`~aegisx.ext.jwk.JSONWebKey`, or an
        :class:`~typing.Awaitable` resolving to it when ``sync`` is ``False``.
    """
    kb = builder() if builder is not None else JSONWebKeyBuilder()
    return _generate(
        builder=kb.hpke(alg),
        kid=kid,
        max_age=max_age,
        sync=sync
    )


def _generate(
    builder: JSONWebKeyBuilder,
    kid: str | None = None,
    use: Literal['sig', 'enc', None] = None,
    key_ops: Iterable[str] | None = None,
    max_age: int | None = None,
    sync: bool = True,
    alg: str | None = None
):
    builder = builder\
        .alg(alg)\
        .use(use)\
        .kid(kid)\
        .max_age(max_age)\
        .with_key_ops(key_ops) # type: ignore
    return builder.build_sync() if sync else builder.build()
