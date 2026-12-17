"""
The :mod:`aegisx.ext.jose` package implements JSON Object
Signing and Encryption (JOSE).

Overview and basic use
======================
The JOSE protocols center around three concepts: JSON Web Key (JWK),
JSON Web Signature (JWS) and JSON Web Encryption (JWE). A JWS can
prove that a message came from a specific sender (authenticity) and
was not modified by malicious actors (integrity). A JWE can then be
used to ensure that only intended recipients can read the contents of
that message (confidentiality).

Get started by creating a JWK and a JWS:

.. code-block:: python

    from aegisx.ext import jwk
    from aegisx.ext import jose

    # Generate an ML-DSA private key with the default
    # parameters.
    k = jwk.dilithium('ML-DSA-87')

    # Use the JWK to sign the message "Hello world!"
    s = jose.encode(k, b'Hello world!')
    print(s)


The above example uses an `asymmetric keypair` to sign the JWS
payload. An asymmetric keypair consists of a private key and a
public key. The private key is used to create the signature,
and the recipient then uses the public key to verify that a
signature was created by that private key:

.. code-block:: python

    # Give this key to the recipient of the signature.
    p = k.as_public()
    print(p.dumps())

    # Alternatively, the JSON Web Key may be exported in the PEM-format,
    # but only for asymmetric keys.
    print(p.pem())

The :mod:`aegisx.ext.jose` package also supports *symmetric keys*. These
can be generated with the :mod:`aegisx.ext.jwk.symmetric()` function.

.. code-block:: python

    from aegisx.ext import jwk

    k = jwk.symmetric(32, use='sig')

When you use a symmetric key, the recipient of a signature also needs
the private key to verify it. Symmetric keys should therefore be used
only internally, or else everyone could forge a signature in your name.

Asymmetric keypairs are used when separate or untrusted parties need to
verify a signature, because the public key allows verification without
granting signing capability. Symmetric keys use a single shared secret and are
typically used when the signer is also the verifier (such as a web server
signing its own session tokens), or between mutually trusted services that
share the same secret

The remainder of the signing examples will use the asymmetric ``ML-DSA-87`` keypair
generated in the first example.

.. warning::

    Never share your private key with anyone. If a private key is exposed
    or compromised, it must be revoked immediately, replaced with a new
    key, and permanently deleted so it is never used again.


When you have a signature and a public key, you can verify it using the
:func:`verify()` function:

.. code-block:: python

    from aegisx.ext import jose
    from aegisx.ext import jwk
    from aegisx.ext import jose

    k = jwk.dilithium('ML-DSA-87')
    p = k.as_public()
    s = jose.encode(k, b'Hello world!')

    jose.verify(p, s)

With a symmetric key, the same key that was used to create the signature is used
to verify the signature:

.. code-block:: python

    from aegisx.ext import jwk
    from aegisx.ext import jose

    k = jwk.symmetric(32, use='sig')

    # Note that if a JSON Web Key does not specify the "alg"
    # claim, you must explicitely specify it when invoking encode()
    print(k.alg)
    s = jose.encode(k, b'Hello world!', alg='HS256')

    # Likewise, you must pass the "algorithms" parameter to
    # verify()
    jose.verify(k, s, algorithms={'HS256'})

    # If the key does not support the algorithms or the signature
    # was created with a different algorithm, an exception is raised:
    jose.verify(k, s)

These are the basics of JSON Web Signatures with :mod:`aegisx.ext.jose`.

Multiple signers
================
The JOSE specifications also support multiple signers for a given payload. A
common scenario where multiple signers are required is the prevention of
invoice fraud. The examples below demonstrate the technical implementation
of such a requirement with :mod:`aegisx.ext.jose`.

Bob and Alice both work at Acme Corp. Bob works in the budgeting department
and Alice is responsible for office supplies. They each have their own
asymmetric key pair to sign off on invoices. Victor from the accounts payable
department holds the public keys of both Bob and Alice so that he can verify
their signatures.

.. literalinclude:: ../../../../src/ext/jose/examples/test_jws_multisignature.py
    :language: python
    :dedent: 4
    :caption: The public key infrastructure of Acme Corp
    :start-after: # [start: setup-pki]
    :end-before: # [end: setup-pki]

While Alice is on vacation, Bob receives an invoice for $100,000
worth of toilet paper rolls, INV2027-0001. He checks if it is in the
budget and then signs off on the invoice to complete his task list for
the day. Alice is responsible for verifying that the goods were actually
ordered and received by her department, but since she is on leave, she
will pick up her part when she returns. Bob begins by creating a
:class:`MultiSignature` instance:

.. literalinclude:: ../../../../src/ext/jose/examples/test_jws_multisignature.py
    :language: python
    :dedent: 4
    :caption: Bob approves the invoice
    :start-after: # [start: bob-approves]
    :end-before: # [end: bob-approves]

.. literalinclude:: ../../../../src/ext/jose/examples/test_jws_multisignature.py
    :language: python
    :dedent: 4
    :caption: Mallory gets impatient
    :start-after: # [start: mallory-impatient]
    :end-before: # [end: mallory-impatient]


.. literalinclude:: ../../../../src/ext/jose/examples/test_jws_multisignature.py
    :language: python
    :dedent: 4
    :caption: Mallory convinces Bob
    :start-after: # [start: mallory-convinces]
    :end-before: # [end: mallory-convinces]


.. literalinclude:: ../../../../src/ext/jose/examples/test_jws_multisignature.py
    :language: python
    :dedent: 4
    :caption: Alice returns
    :start-after: # [start: alice-returns]
    :end-before: # [end: alice-returns]

Supported algorithms
====================
The :mod:`aegisx.ext.jose` implementation of JOSE supports the following signing and
encryption algorithms:

+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| **Algorithm**                     | **Description**                               | **Version**   | **Purpose**               |
+===================================+===============================================+===============+===========================+
| ``HS256``                         | HMAC using SHA-256                            | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``HS384``                         | HMAC using SHA-384                            | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``HS512``                         | HMAC using SHA-512                            | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``RS256``                         | RSA with PKCS #1 1.5 and SHA-256              | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``RS384``                         | RSA with PKCS #1 1.5 and SHA-384              | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``RS512``                         | RSA with PKCS #1 1.5 and SHA-512              | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``PS256``                         | RSA with PSS and SHA-256                      | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``PS384``                         | RSA with PSS and SHA-384                      | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``PS512``                         | RSA with PSS and SHA-512                      | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ES256``                         | ECDSA using P-256 and SHA-256                 | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ES384``                         | ECDSA using P-384 and SHA-384                 | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ES512``                         | ECDSA using P-521 and SHA-512                 | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ES256K``                        | ECDSA using P-256K and SHA-256                | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``EdDSA``                         | ECDSA using Ed448 or Ed25519                  | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``Ed448``                         | ECDSA using Ed448                             | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``Ed25519``                       | ECDSA using Ed25519                           | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ML-DSA-44``                     | ML-DSA-44 as described in US NIST FIPS 204    | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ML-DSA-65``                     | ML-DSA-65 as described in US NIST FIPS 204    | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``ML-DSA-87``                     | ML-DSA-87 as described in US NIST FIPS 204    | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| **Non-standard algorithms**                                                                                                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``BS256``                         | ECDSA using ``brainpoolP256r1`` and SHA-256   | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``BS384``                         | ECDSA using ``brainpoolP384r1`` and SHA-384   | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``BS512``                         | ECDSA using ``brainpoolP512r1`` and SHA-512   | 1.0.0         | Signing                   |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+
| ``Sr25519``                       | Schnorr-signatures with Ristretto-compressed  | 1.0.0         | Signing                   |
|                                   | Curve25519                                    |               |                           |
+-----------------------------------+-----------------------------------------------+---------------+---------------------------+


Public API
==========

``encode()``
------------

.. autofunction:: encode

``verify()``
------------

.. autofunction:: verify


Deviations
==========
The :mod:`aegisx.ext.jose` JOSE implementation deviates from the standards
on the points listed below.

- For both JWS and JWE, objects that have multiple signers or recipients
  that specified conflicting parameters in either the protected or unprotected
  headers are rejected by :func:`verify()` and :func:`decrypt()`.
- A duplicate signature (based on JWK thumbprint) always causes the complete
  rejection of a JWS.
- If a JOSE header specifies the ``jwk`` parameter, the JWK ``kid`` and
  ``alg`` parameters must either be absent from the JWK or match the
  corresponding JOSE header parameters; otherwise, it is considered a
  schema violation.
  
"""
from typing import Any
from typing import Awaitable
from typing import Literal

import pydantic

from aegisx.protocols import ISigner
from aegisx.ext import jwk
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk import JSONWebKeySigner
from aegisx.ext.jwk.models import JSONWebKey
from .bases import BaseSignatureVerifier
from .models import JOSEValidationContext
from .models import JOSEValidationPolicy
from .models import MultiSignature
from .models import NullValidationContext
from .models import Signature
from .models import SignatureFactory
from .types import ForbiddenAlgorithm
from .types import JWSHeaderParameters
from .types import HeaderParameterConflict
from .types import TokenException
from .types import TokenSyntaxError
from ._signaturebuilder import SignatureBuilder
from ._signatureverifier import SignatureVerifier


__all__: list[str] = [
    'encode',
    'inspect',
    'BaseSignatureVerifier',
    'ForbiddenAlgorithm',
    'HeaderParameterConflict',
    'JSONWebKey',
    'JOSEValidationContext',
    'JOSEValidationPolicy',
    'MultiSignature',
    'TokenException',
    'Signature',
    'SignatureBuilder',
    'SignatureFactory',
    'SignatureVerifier',
]


def encode(
    k: JSONWebKey | dict[str, Any],
    payload: bytes | dict[str, Any],
    *,
    alg: str | None = None,
    media_type: str | None = None,
    signer: ISigner | None = None,
    detached: bool = False,
    header: JWSHeaderParameters | None = None,
    format: Literal['compact', 'flattened', 'general'] = 'compact',
    unencoded: bool = False,
    sync: bool = True
) -> bytes | Awaitable[bytes]:
    """Sign and encode `payload` to a JSON Web Signature (JWS) using
    JSON Web Key (JWK) `k`. Return a byte-sequence holding the JWS,
    or an awaitable if ``sync=False``.

    The signing algorithm may be specified using the `alg` parameter. If
    ``alg=None``, then the :attr:`~aegisx.ext.jwk.JSONWebKey.alg` is used
    when not None, otherwise a :class:`ValueError` is raised.

    If `payload` is a mapping, serialize it to JSON and encode the
    result to urlencoded base64. Unless the `media_type` argument
    specifies otherwise, it is assumed to be a JSON Web Token (JWT).

    The `media_type` parameter is a string holding an IANA media type.
    If the prefix is ``application/``, it may be omitted, if the subtype
    does not contain a ``/``. This is not recommended however, as it is
    good practice to use fully-qualified media types internally. If
    applicable, the media type is automatically shortened and lower-cased
    on serialization of the JWS.

    The `signer` parameter may be used to control the signing operation
    and to implement support for custom cryptographic backends. If omitted,
    it defaults to ``None`` and :class:`aegisx.ext.jwk.JSONWebKeySigner` is
    used in conjunction with the `k` parameter.

    If `detached` is ``True``, then a JWS with a detached payload is created
    and the ``payload`` member is absent from the result.

    When the `unencoded` parameter is ``True``, the JWS payload is not encoded
    to urlsafe base64. Instead, the `payload` parameter is enclosed as-is in
    the resulting token. This is the implementation of :rfc:`7797`, setting
    the ``b64`` header parameter to ``True`` and marking it as critical.

    Async callers may invoke :func:`encode()` by setting the `sync` argument
    to ``False``.
    """
    if isinstance(k, dict):
        k = jwk.parse(k)
    builder = SignatureBuilder()\
        .with_algorithm(alg)\
        .with_payload(payload, media_type=media_type)\
        .with_unprotected(header)\
        .with_serialization(format)
    if detached:
        builder = builder.detach()
    if unencoded:
        builder = builder.unencoded()
    return builder.build(
        signer=signer or jwk.JSONWebKeySigner(k),
        sync=sync
    )


def jws(
    payload: bytes | None = None,
    detached: bool = False,
    encode: bool = True,
    cty: str | None = None,
    format: Literal['compact', 'flattened', 'general'] = 'compact'
) -> MultiSignature:
    if payload is None and not detached:
        raise ValueError('The `detached` argument must be True if `payload` is None.')
    if not encode:
        raise NotImplementedError
    builder = SignatureBuilder()\
        .with_payload(payload, media_type=cty)\
        .with_serialization(format)
    if not encode:
        builder = builder.disable_b64_encoding()
    if detached:
        builder = builder.detach()
    return builder.jws()


def verify(
    k: JSONWebKey | BaseSignatureVerifier,
    s: bytes | str,
    *,
    algorithms: set[str | JSONWebAlgorithm] | None = None,
    payload: bytes | None = None,
    cls: type[MultiSignature] = MultiSignature,
    min_signatures: int | None = None,
    policy: JOSEValidationPolicy | None = None,
    sync: bool = True
) -> tuple[MultiSignature, tuple[tuple[Signature, JSONWebKey], ...]] | Awaitable[tuple[MultiSignature, tuple[tuple[Signature, JSONWebKey], ...]]]:
    """Verify JSON Web Signature `s` using `k` and optional algorithms `algorithms`.
    If :func;`verify()` returns without exceptions, the JWS is valid. The return
    value is a tuple consisting of a :class:`MultiSignature` and a sequence of
    (:class:`Signature`, :class:`~aegisx.ext.jwk.JSONWebKey`) instances representing
    the valid signatures and their public or symmetric keys.

    Verification is performed in thee steps: first syntactic validation, then
    semantic validation and finally signature verification. If any of these
    steps fail, then an instance of :exc:`~aegisx.ext.jose.InvalidSignature`
    is raised.

    If `k` is a :class:`~aegisx.ext.jwk.JSONWebKey` instance and it does
    not specify the :attr:`~aegisx.ext.jwk.JSONWebKey.alg` claim, then the
    `algorithms` parameter is required. The `algorithms` parameter is ignored
    if `k` is an instance of :class:`~aegisx.ext.jose.BaseSignatureVerifier`,
    which is expected to verify that the JWS uses an allowed algorithm.

    For a JWS with a detached payload, the `payload` parameter is the payload. If
    `s` also contains a payload, then an exception is raised. Likewise the `payload`
    parameter must be not ``None`` if the JWS does not have a payload.

    The `cls` parameter may be used to override the JWS model. It must be
    (a subclass of) :class:`MultiSignature`.

    The `min_signatures` parameter sets how many signatures should be valid
    on the JWS instance *and* signed by unique keys.

    For more complex verification and validation a :class:`JOSEValidationPolicy`
    instance may be used. See :class:`JOSEValidationPolicy`.

    Async callers may invoke :func:`verify()` by setting the `sync` argument
    to ``False``.
    """
    assert isinstance(payload, bytes) or payload is None
    if policy is not None and (algorithms or min_signatures):
        raise ValueError(
            'If a JOSEValidationPolicy is provided then the `algorithms`, '
            '`min_signatures` arguments must be omitted.'
        )
    if (algorithms := algorithms or set()):
        algorithms = {
            JSONWebAlgorithm.get(alg)
            if not isinstance(alg, JSONWebAlgorithm)
            else alg
            for alg in algorithms
        }

    # Construct the policy
    policy = policy or JOSEValidationPolicy.model_validate({
        'allowed_signing_algorithms': algorithms,
        'min_signatures': min_signatures or 1,
        'min_verified_signatures': 'required'
    })
    if isinstance(k, JSONWebKey):
        policy.verify_key('verify', k)
        k = SignatureVerifier(k, algorithms=policy.allowed_signing_algorithms)

    jws = inspect(s, context=JOSEValidationContext(policy=policy))
    if jws.payload and payload:
        raise ValueError(f'The.JWS payload must be detached if `payload` is not None.')
    if (payload := payload or jws.raw_payload) is None:
        raise ValueError(f'The `payload` parameter is required for detached signatures.')
    assert isinstance(payload, bytes), repr(payload)

    return k.verify(jws, payload, policy=policy, sync=sync)


def inspect(
    obj: bytes | str | dict[str, Any],
    context: JOSEValidationContext | None = None
) -> MultiSignature:
    """Inspects a JOSE object, without performing further validation."""
    adapter = pydantic.TypeAdapter(MultiSignature)
    compact = False
    ctx = context or NullValidationContext()
    if isinstance(obj, str):
        obj = obj.encode().strip()
    if isinstance(obj, bytes) and obj.startswith(b'ey'):
        if obj.count(b'.') == 4:
            raise NotImplementedError("JWE is not implemented.")
        if obj.count(b'.') not in {2,4}:
            raise TokenSyntaxError("Not a JOSE object.")
        compact = True
    try:
        match compact or isinstance(obj, dict):
            case True:
                o = adapter.validate_python(obj, by_alias=True, context=ctx)
            case False:
                assert isinstance(obj, bytes)
                o = adapter.validate_json(obj, by_alias=True, context=ctx)
    except pydantic.ValidationError as exc:
        for error in exc.errors():
            match error['type']:
                case 'forbidden_algorithm':
                    raise ForbiddenAlgorithm(error['msg'])
                case 'json_invalid':
                    raise TokenSyntaxError("Could not deserialize the JOSE object as JSON.")
                case 'jws_header_conflict' | 'jwe_header_conflict':
                    raise HeaderParameterConflict
                case _:
                    raise
                    raise TokenSyntaxError
        else:
            raise TokenSyntaxError("Not a JOSE object.")
    return o