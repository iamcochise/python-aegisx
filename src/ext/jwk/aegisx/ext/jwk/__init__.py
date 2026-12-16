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


``CertificateSigner``
---------------------

.. autoclass:: CertificateSigner
    :members: sign
    :exclude-members: __init__,__new__


:mod:`aegisx.ext.jwk.models`
============================

.. module:: aegisx.ext.jwk.models

``JSONWebKey``
--------------

.. autoclass:: JSONWebKey
    :members:
    :exclude-members: __init__,__new__,copy,model_config,model_dump,model_post_init,model_validate,parse


``JSONWebKeySet``
-----------------

.. autoclass:: JSONWebKeySet
    :members:
    :exclude-members: copy,model_config,model_post_init


:mod:`aegisx.ext.jwk.types`
===========================
.. module:: aegisx.ext.jwk.types

.. autoclass:: ForbiddenKeyOperation
    :exclude-members: __init__,__new__

.. autoclass:: ForbiddenKeyUse
    :exclude-members: __init__,__new__



Deviations
==========
The :mod:`aegisx.ext.jwk` package deviates from the standard with regards to the following:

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
from ._certificatesigner import *
from ._jsonwebkeysigner import *
from ._generation import *
from ._jsonwebkeybackend import *
from ._parsing import *


__all__: list[str] = [
    'CertificateSigner',
    'JSONWebKeyBackend',
    'JSONWebKeySigner',
    'parse',
    'dilithium',
    'ec',
    'hpke',
    'rsa',
    'symmetric',
]



