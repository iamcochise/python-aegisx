"""
The :mod:`aegisx.ext.jwt` package implements functionality to create, validate and inspect a JSON Web
Token (JWT), as specified in :rfc:`7519`. A JWT is a compact, URL-safe open standard for securely
transmitting claims as a JSON object between two parties. This package implements only JWT syntax
and semantics, for signing and encryption see :mod:`aegisx.ext.jose`.

Overview and basic use
----------------------
A core concept to the JWT specification (and those of JOSE in general) are *claims*. Claims are
key/value pairs representing a fact about something, such as a user identity. The core document
:rfc:`7519` specifies the syntax and semantics of seven (optional) claims:

- The **iss** (issuer) claim identifies the principal that issued the JWT.
- The **sub** (subject) claim identifies the principal that is the subject of the JWT.
- The **aud** (audience) claim identifies the recipients that the JWT is intended for. If
  the **aud** claim is present and the receiver is not listed, then it must consider the
  token invalid.
- The **exp** (expiration time) claim identifies the expiration time on or after which
  the JWT must not be accepted for processing. If the date/time specified by the **exp**
  claim are on or **before** the current date/time, then the receiver must consider
  the JWT invalid.
- The **nbf** (not before) claim identifies the time before which the JWT must not be
  accepted for processing. Like **exp**, but the current date/time must be **after**
  the date/time specified by **nbf**.
- The **iat** (issued at) claim identifies the time at which the JWT was
  issued.
- The **jti** (JWT ID) claim provides a unique identifier for the JWT. It must not
  be re-used.

Additional claims may be specified by other standards (such as OpenID) or be
private to a specific system. Central to the :mod:`aegisx.ext.jwt` package
is the :class:`JSONWebToken` object, which represents a set of claims.


Creating and using a JWT
++++++++++++++++++++++++
To run the examples below in the Docker-based playground, execute:

.. code-block:: bash

    docker run --rm -it cochise/python-aegisx:playground


A :class:`JSONWebToken` instance is never created directly. It is instantiated by calling
the :func:`create()` function:

.. code-block:: python

    from aegisx.ext import jwt

    t = jwt.create({'iss': 'John Doe', 'sub': 'me'})

By default, non-standard (private) claims are not supported, so running ``jwt.create({'foo': 'bar'})``
will raise an exception, as ``foo`` is not defined in :rfc:`7519`. To use private claims, you can
specify ``extra='allow'`` or use a :class:`JSONWebToken` subclass and pass it as the ``cls`` parameter:

.. code-block:: python

    from aegisx.ext import jwt

    # With extra='allow'
    t = jwt.create({'foo': 'bar'}, extra='allow')
    print(repr(t))

    # With a subclass
    class CustomToken(jwt.JSONWebToken):
        foo: str

    t = jwt.create({'foo': 'bar'}, cls=CustomToken)
    print(repr(t))

A :class:`JSONWebToken` can be encoded for use as a payload in a JSON Web Signature (JWS)
or JSON Web Encryption (JWE) object by invoking the :meth:`JSONWebToken.encode()` method:

.. code-block:: python

    from aegisx.ext import jwt

    t = jwt.create({'iss': 'John Doe', 'sub': 'me'})
    print(t.encode())
    # Prints b'eyJpc3MiOiJKb2huIERvZSIsInN1YiI6Im1lIn0'. If you are creating a
    # JWS with an unencoded payload (see RFC 7797), set b64=False.
    print(t.encode(b64=False)) # prints b'{"iss":"John Doe","sub":"me"}'


Parsing and validating a JWT
++++++++++++++++++++++++++++
A JWT can be parsed using the :func:`parse()` function. By default, it checks the syntax and
applies the following validation rules:

1. The ``exp`` and ``nbf`` claims must be valid relative to the current system time. To account
   for clock-skew, the ``leeway`` argument may be provided, which defaults to 10 seconds.
2. If the ``aud`` member is present, then at least one of the listed audiences must
   be supplied to :func:`parse()`.
3. The ``iat`` claim must be in the past relative to the current system time. Like ``exp``
   and ``nbf``, clock-skew is accounted for with the ``leeway`` argument.


.. code-block:: python

    import datetime
    from aegisx.ext import jwt

    p = jwt.create({'iss': 'John Doe', 'sub': 'me'}).encode()
    print(jwt.parse(p))


    # If there is an audience, then it must be whitelisted.
    p = jwt.create({'aud': 'https://github.com'}).encode()
    jwt.parse(p, audience={'https://github.com'})


    # A token within the leeway is accepted:
    now = datetime.datetime.now(datetime.timezone.utc)
    jwt.parse(
        jwt.create({'nbf': now + datetime.timedelta(seconds=5)}).encode(),
        leeway=10
    )

    # This will raise an exception:
    now = datetime.datetime.now(datetime.timezone.utc)
    jwt.parse(
        jwt.create({'nbf': now + datetime.timedelta(seconds=5)}).encode(),
        leeway=4
    )

For more complex security profiles, two additional classes are provided:

1. The :class:`TokenValidationProfile` class to control the behavior on isolated
   token validation.
2. The :class:`TokenValidator` class to validate tokens in a wider context, also
   allowing remote calls (for example, to validate the uniqueness of the ``jti`` claim).
   It provides a synchronous and an asynchronous interface.


Inspecting a JWT
++++++++++++++++
In some use cases the claims in a token must be known prior to validation. For
this scenario the :func:`inspect()` function is provided. When using this function
to decode and deserialize a JWT, no semantic validation is performed, only schema
validation. It returns a :class:`JSONWebToken` instance or, if the `cls` argument is
provided, a subclass thereof.

.. code-block:: python

    import base64

    from aegisx.ext import jwt

    # Manually create an invalid JWT
    t = base64.urlsafe_b64encode(b'{"exp": 0}')

    print(jwt.inspect(t))


Public API
----------
The :mod:`aegisx.ext.jwt` package export the following public interface:

``deserialize()``
+++++++++++++++++

.. autofunction:: deserialize


``inspect()``
+++++++++++++

.. autofunction:: inspect


``parse()``
+++++++++++

.. autofunction:: parse


``JSONWebToken``
++++++++++++++++

.. class:: JSONWebToken

    .. autoproperty:: JSONWebToken.claims

    .. automethod:: aegisx.ext.jwt.JSONWebToken.encode(b64=True)


``TokenValidationProfile``
++++++++++++++++++++++++++

.. autoclass:: TokenValidationProfile
    :members:
    :exclude-members: model_config, __init__,trusted_domains


Deviations from RFC 7519
------------------------
- :rfc:`7519` does not specify that the ``iat`` claim must be in the
  past. This library assumes that an ``iat`` date/time in the future
  is an absurd statement and that from a security perspective,
  absurd statements are never a good sign.
"""
from .models import ClaimSpec
from .models import JSONWebToken
from .models import TokenValidationProfile
from .models import TokenValidationContext
from .public import create
from .public import deserialize
from .public import inspect
from .public import parse
from .types import InvalidToken


__all__: list[str] = [
    'ClaimSpec',
    'InvalidToken',
    'JSONWebToken',
    'TokenValidationContext',
    'TokenValidationProfile',
    'create',
    'deserialize',
    'inspect',
    'parse',
]