"""
The :mod:`aegisx.ext.jwk` package exposes a public interface to generate
and parse JSON Web Keys (JWKs) into :class:`JSONWebKey` objects.

Overview and basic use
======================
Generating a JSON Web Key is a simple as running one of the top-level functions
in :mod:`aegisx.ext.jwk`:

.. code-block:: python

    from aegisx.ext import jwk

    k = jwk.rsa(2048)

The above example generates an RSA key with a 2048-bit length. Other key types may be
generated using the :func:`ec`, :func:`dilithium`, :func:`mlkem` and :func:`symmetric`
functions.

In its core a JWK is a mapping claims. The ``kty`` claim is always present, indicating
the key type (one of ``oct``, ``AKP``, ``EC``, ``OKP`` or ``RSA``). If you already have
a JWK, you can parse it into a :class:`JSONWebKey` instance using the :func:`parse()`
function:

.. code-block:: python

    from aegisx.ext import jwk

    k = {
        "kty": "EC",
        "crv": "P-256",
        "x": "AIHwhnkqz0Y88HpBHKVcBEG4UqeTYA7TTG7eFkS5v_Av",
        "y": "AO-LL53CMFcV4EMnvyVKKYtVQfjg0hT_LO__TLUyvaih",
        "d": "APYhKKRMsbm6h2zKKT8o9TFXrtvpW0uCbfj88Ga9q4di"
    }

    print( jwk.parse(k) )

A :class:`JSONWebKey` may also be constructed from a PEM-encoded key,
provided that the key they is either RSA, elliptic curve, Edwards-curve
or ML-DSA:

.. code-block:: python

    from aegisx.ext import jwk

    pem = b\"\"\"-----BEGIN PRIVATE KEY-----
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgetOC4N8n0cIM2lhz
    9UkEN9xjJYnlhv61OiHKAb2DN2GhRANCAAQoiDmhHJmQhSD7eRc9b/RSnAlC5Yug
    lpAj6lWEu8i+Nhg9RBUv/vbhcBxJHOxcbZ+SppUGzs5i3ZFQuU3SN2f2
    -----END PRIVATE KEY-----\"\"\"

    print (jwk.parse(pem))


.. warning:: Password-protected private keys are not supported.


Conversely, a :class:`JSONWebKey` instance can be converted to JSON-encoding
or the PEM format:

.. code-block:: python

    from aegisx.ext import jwk

    k = jwk.ec()

    # Prints the key serialized in the JSON format.
    print( k.dumps(indent=2) )

    # Prints the key in the PEM format.
    print( k.pem() )


The :meth:`JSONWebKey.pem()` and :meth:`JSONWebKey.dumps()` allow the
:mod:`aegisx.ext.jwk` package to be used in conjunction with other Python
JOSE libraries:

.. code-block:: python

    # With the PyJWT package
    import jwt
    from aegisx.ext import jwk

    k = jwk.ec()
    p = k.as_public().pem()
    encoded = jwt.encode({"some": "payload"}, k.pem(), algorithm="ES256")
    print( jwt.decode(encoded, p, algorithms=["ES256"]))

Refer to the public interface below for more complex use cases.

Public API
==========

``rsa()``
---------

.. autofunction:: rsa


``ec()``
--------

.. autofunction:: ec


``dilithium()``
---------------

.. autofunction:: dilithium


``symmetric()``
---------------

.. autofunction:: symmetric


``parse()``
-----------

.. autofunction:: parse


``JSONWebKey``
--------------

.. autoclass:: JSONWebKey
    :members: dump,dumps,pem
    :exclude-members: __init__,__new__


``JSONWebKeySet``
-----------------

.. autoclass:: JSONWebKeySet
    :members:
    :exclude-members: copy,model_config,model_post_init


``JSONWebKeyBuilder``
---------------------

.. autoclass:: JSONWebKeyBuilder
    :members:
    :exclude-members: build_sync


Deviations
==========
The :mod:`aegisx.ext.jwk` package deviates from the standard with regards to the following:

- A JSON Web Key (JWK) object may include a non-standard ``tsa`` parameter.
  The ``tsa`` value is a two-dimensional JSON array of string arrays
  (`string[][]`), where each inner array contains at least one string. The
  first string in each inner array is a standard Base64-encoded (:rfc:`4648`
  Section 4, not base64url-encoded) DER-encoded :rfc:`3161` Time-Stamp Token
  (TST) whose ``messageImprint`` is the SHA-256 digest of the canonical
  rfc:`7638` JWK JSON object. Any subsequent strings in the inner array are
  standard Base64-encoded (:rfc:`4648` Section 4) DER-encoded PKIX (:rfc:`5280`)
  X.509 certificates forming the TSA's certificate chain used to verify the
  Time-Stamp Token (with each subsequent certificate certifying the
  preceding one). If the ``tsa`` claim contains multiple TSTs, they MUST NOT
  be issued by CAs in the same security domain.
- :rfc:`7517` (Section 4.3) states that the ``use`` and ``key_ops`` parameters
  SHOULD NOT be used together, and that if both are used, the information
  they convey MUST be consistent. This implementation permits both
  parameters to be present simultaneously, requires them to be consistent,
  and gives precedence to the more specific ``key_ops`` parameter.
- While :rfc:`7517` (Section 4.3) permits combining unrelated operations in
  ``key_ops`` (only stating that multiple unrelated operations SHOULD NOT be
  specified), this implementation requires that signing and encryption
  operations MUST NOT be mixed in ``key_ops``, unless validation is
  performed in ``'lax'`` mode.
- :rfc:`7517` (Section 4.4) does not explicitly require the ``alg`` parameter to
  be consistent with ``use`` or ``key_ops``. However, in this implementation, if
  the ``alg`` parameter is present, it MUST be compatible with both ``use`` and
  ``key_ops``. This also applies to the ``kty`` and ``crv`` parameters.
"""
from typing import Any
from typing import Awaitable
from typing import Callable
from typing import Iterable
from typing import Literal

from .builder import JSONWebKeyBuilder
from ._jsonwebkeysigner import JSONWebKeySigner
from ._jsonwebkeyverifier import JSONWebKeyVerifier
from .models import JSONWebKey
from .models import JSONWebKeySet
from .parser import KeyParser
from .types import RSAKeyLength
from .types import ForbiddenKeyOperation
from .types import ForbiddenKeyUse
from .types import InvalidSignature
from .types import KeyOperationType
from . import models
from . import types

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
    'parse',
    'models',
    'rsa',
    'symmetric',
    'types'
]


def parse(k: bytes | str | dict[str, Any], parser: KeyParser | None = None):
    """Parse a (JSON-encoded) JSON Web Key into a :class:`JSONWebKey`
    instance.
    """
    return JSONWebKey.parse(k)


def rsa(
    length: RSAKeyLength = 2048,
    use: Literal['sig', 'enc', None] = None,
    builder: Callable[[], JSONWebKeyBuilder] | None = None,
    kid: str | None = None,
    key_ops: Iterable[Literal['sign', 'verify', 'unwrapKey', 'wrapKey']] | None = None,
    max_age: int | None = None,
    alg: str | None = None,
    sync: bool = True
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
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
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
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
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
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
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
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
) -> models.JSONWebKey | Awaitable[models.JSONWebKey]:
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
