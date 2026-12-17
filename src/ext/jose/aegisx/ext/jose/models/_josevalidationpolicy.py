import re
from typing import Iterable
from typing import Literal
from typing import TYPE_CHECKING

import pydantic
import pydantic_core
from libcanonical.types import DomainName
from libcanonical.types import HTTPResourceLocator

from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.models import JSONWebKey
from aegisx.ext.jwk.types import KeyOperationType
from aegisx.ext.jose.types import InvalidSignature
from aegisx.ext.jose.types import JOSEMediaType
if TYPE_CHECKING:
    from ._josevalidationcontext import JOSEValidationContext
    from ._signature import Signature
    from ._multisignature import MultiSignature


class JOSEValidationPolicy(pydantic.BaseModel):
    model_config = {'extra': 'forbid'}

    #: The accepted signing algorithms for a JSON Web Signature (JWS). The
    #: default is ``{'ES256', 'ES384', 'ES512', 'Ed25519', 'RS256',
    #: 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'}``.
    allowed_signing_algorithms: set[JSONWebAlgorithm] = pydantic.Field(
        default_factory=lambda: {
            JSONWebAlgorithm.get('HS256'),
            JSONWebAlgorithm.get('HS384'),
            JSONWebAlgorithm.get('HS512'),
            JSONWebAlgorithm.get('ES256'),
            JSONWebAlgorithm.get('ES384'),
            JSONWebAlgorithm.get('ES512'),
            JSONWebAlgorithm.get('Ed25519'),
            JSONWebAlgorithm.get('RS256'),
            JSONWebAlgorithm.get('PS384'),
            JSONWebAlgorithm.get('ML-DSA-44'),
            JSONWebAlgorithm.get('ML-DSA-65'),
            JSONWebAlgorithm.get('ML-DSA-87')
        }
    )

    #: The accepted key encryption and key wrapping algorithms (``alg``)
    #: for JWE. The default value is ``{'RSA-OAEP-256', 'A256KW',
    #: 'ECDH-ES+A256KW', 'A256GCMKW'}``.
    allowed_key_wrapping_algorithms: set[JSONWebAlgorithm] = pydantic.Field(
        default_factory=lambda: {
            JSONWebAlgorithm.get('RSA-OAEP-256'),
            JSONWebAlgorithm.get('A256KW'),
            JSONWebAlgorithm.get('ECDH-ES+A256KW'),
            JSONWebAlgorithm.get('A256GCMKW')
        }
    )

    #: The accepted content encryption algorithms for JSON Web Encryption (JWE).
    #: The default is ``{'A256GCM'}``. This applies to both the JWE ``enc``
    #: parameter and the underlying AEAD of Hybrid Public Key Encryption
    #: (HPKE) in both integrated encryption and key encryption modes.
    allowed_encryption_algorithms: set[JSONWebAlgorithm] = pydantic.Field(
        default_factory=lambda: {
            JSONWebAlgorithm.get('A256GCM')
        }
    )

    #: Specifies wether the :attr:`~aegisx.ext.jwk.JSONWebKey.alg` claim is
    #: required on JSON Web Keys. Default is ``'required'``.
    jwk_alg_claim: Literal['optional', 'required'] = pydantic.Field(
        default='optional'
    )

    #: Specifies the allowed token types by the ``typ`` header. Defaults to
    #: ``{'application/jose', 'application/jose+json', 'application/jwt'}``.
    #: The ``typ`` header must either be absent or contain one of these values.
    token_types: set[JOSEMediaType] = pydantic.Field(
        default_factory=lambda: {
            JOSEMediaType('application/jose'),
            JOSEMediaType('application/jose+json'),
            JOSEMediaType('application/jwt'),
        }
    )

    #: Specifies the allowed media types for the ``cty`` header parameter.
    #: If the ``cty`` header is absent, the payload is expected to be a
    #: JWT Claims Set (not a nested JOSE object). If ``cty`` is present,
    #: its canonicalized value must be one of these values. Defaults to
    #: ``{'application/jose', 'application/jose+json', 'application/jwt'}``.
    payload_types: set[JOSEMediaType] = pydantic.Field(
        default_factory=lambda: {
            JOSEMediaType('application/jose'),
            JOSEMediaType('application/jose+json'),
            JOSEMediaType('application/jwt'),
        }
    )

    #: Specifies trusted domains from which public keys and certificates
    #: may be resolved (for example via ``jku`` or ``x5u``). An empty set
    #: disables remote key and certificate resolution.
    trusted_domains: set[DomainName] = pydantic.Field(
        default=set()
    )

    #: Specifies trusted issuers for the JWE ``iss`` header parameter
    #: (for example when replicated into the header per RFC 7519
    #: Section 5.3). Each entry may be an :class:`HTTPResourceLocator`
    #: or ``str`` for an exact match, or a compiled :class:`re.Pattern`
    #: to match against the issuer value. When non-empty, the ``iss``
    #: header must match at least one entry in this set. Defaults to an
    #: empty set.
    trusted_issuers: set[HTTPResourceLocator | str | re.Pattern[str]] = pydantic.Field(
        default=set()
    )

    #: A set specifying the allowed curves for both signing and encryption
    #: (applied to ``EC`` and ``OKP`` keys). The default is
    #: ``{'P-256', 'P-384', 'P-521', 'Ed25519', 'X25519'}``.
    allowed_curves: set[str] = pydantic.Field(
        default_factory=lambda: {
            'P-256',
            'P-384',
            'P-521',
            'Ed25519',
            'X25519'
        }
    )

    #: Minimum length in bits for RSA keys. The default is ``2048``.
    min_rsa_key_length: int = pydantic.Field(
        default=2048,
        ge=2048
    )

    #: Max length in bits for RSA keys. The default is ``4096``.
    max_rsa_key_length: int = pydantic.Field(
        default=4096,
        le=16384,
        ge=2048
    )

    #: Indicates if detached JWS payloads are accepted. The default is
    #: ``forbid``, causing a JWS with a detached payload to be rejected.
    #: If :attr:`detached` is ``allow``, then detached payloads are
    #: accepted, and with ``require`` they are mandatory.
    detached: Literal['forbid', 'allow', 'require'] = pydantic.Field(
        default='forbid'
    )

    #: Specifies the minimum number of signatures required on a JWS. The
    #: default is ``1``. Any value greater than ``1`` implicitly disallows
    #: JWS Compact Serialization, as it carries only a single signature. A
    #: signature is considered unique based on the (public) key thumbprint.
    min_signatures: int = pydantic.Field(
        default=2,
        ge=1
    )

    #: Specifies how many signatures on a JWS must verify successfully:
    #: ``required`` requires at least :attr:`min_signatures` signatures
    #: to be valid, while ``all`` requires every signature on the JWS to
    #: be valid. The default is ``all``.
    min_verified_signatures: Literal['all', 'required'] = pydantic.Field(
        default='all'
    )

    #: Specifies the ``x5c`` validation mode. Choose ``leaf`` to only
    #: verify that the public key in the leaf certificate matches the
    #: known, trusted signing key and signed the JWS (without validating
    #: trust in the certificate chain itself); use ``full`` for full
    #: PKIX chain validation. If the provided chain does not chain up to
    #: a locally trusted certificate (or fails path validation),
    #: verification of the signature fails. When set to ``leaf`` or
    #: ``full``, an X.509 certificate or chain is required via ``x5c``
    #: or ``x5u`` in the JWS protected header, or via ``x5c`` or ``x5u``
    #: on the JSON Web Key (JWK) itself (whether embedded with ``jwk``,
    #: fetched via ``jku``, or supplied directly).
    #:
    #: The default value is ``forbid``, indicating that the ``x5c``
    #: parameter is not allowed (the JWS is rejected). Choose ``ignore``
    #: to allow the parameter without validating it.
    x5c_validation_mode: Literal['leaf', 'full', 'forbid', 'ignore'] = pydantic.Field(
        default='forbid'
    )

    #: Specifies how to handle Certificate Revocation Lists (CRLs) when
    #: :attr:`x5c_validation_mode` is ``full``. CRL distribution points
    #: are only fetched and evaluated after the certificate chain itself
    #: has been validated against a trusted root. When ``require`` is
    #: used, a CRL distribution point **must** be present on every
    #: non-root certificate in the chain and be successfully verified.
    #: The value ``if-present`` verifies the CRL when distribution
    #: points are present, and skips CRL checks if none are specified;
    #: ``ignore`` disables CRL checks completely. The default is
    #: ``require``.
    x5c_crl_policy: Literal['require', 'ignore', 'if-present'] = pydantic.Field(
        default='require'
    )

    #: Specifies the maximum age of locally cached CRLs, in seconds. If
    #: this value is ``0``, then CRLs are fetched on every validation.
    #: Cached CRLs are also refreshed earlier if their ``nextUpdate``
    #: timestamp has passed. The default is ``3600``.
    x5c_crl_max_age: int = pydantic.Field(
        default=3600,
        ge=0
    )

    #: The trusted domains for the ``x5u`` parameter. Trusted domains from
    #: which X.509 certificate chains may be fetched via the ``x5u`` parameter
    #: (on the JWS header or JWK). An empty set disables remote ``x5u`` resolution.
    #: A domain in :attr:`trusted_domains` is also trusted for ``x5u``.
    x5u_trusted_domains: set[DomainName] = pydantic.Field(
        default=set()
    )

    @pydantic.model_validator(mode='after')
    def _validate_rsa_key_bounds(self):
        if self.max_rsa_key_length < self.min_rsa_key_length:
            raise ValueError('max_rsa_key_length must be >= min_rsa_key_length.')
        return self

    def apply(
        self,
        context: 'JOSEValidationContext',
    ) -> None:
        pass

    def can_detach(self) -> bool:
        """Return a boolean indicating if the policy allows detached payloads."""
        return self.detached in {'allow', 'require'}

    def filter_algorithms(
        self,
        op: Literal['sign', 'verify', 'wrapKey', 'unwrapKey', 'encrypt', 'decrypt'],
        algorithms: Iterable[JSONWebAlgorithm]
    ) -> set[JSONWebAlgorithm]:
        algorithms = set(algorithms)
        match op:
            case 'sign' | 'verify':
                algorithms &= self.allowed_signing_algorithms
            case 'encrypt' | 'decrypt':
                algorithms &= self.allowed_encryption_algorithms
            case 'wrapKey' | 'unwrapKey':
                algorithms &= self.allowed_key_wrapping_algorithms

        # TODO: filter out HPKE
        return algorithms

    def must_detach(self) -> bool:
        """Return a boolean indicating if the policy requires detached payloads."""
        return self.detached == 'require'

    def verify_jws(self, jws: 'MultiSignature'):
        if not self.allowed_signing_algorithms.issuperset((used := jws.algorithms())):
            forbidden = used - self.allowed_signing_algorithms
            raise pydantic_core.PydanticCustomError(
                'forbidden_algorithm',
                'Signatures with the following algorithms are not permitted: {values}',
                {'values': ", ".join(sorted(map(str, forbidden)))}
            )
        if not self.can_detach() and jws.is_detached():
            raise ValueError('Detached JWS payloads are not allowed.')
        if self.must_detach() and not jws.is_detached():
            raise ValueError('A detached JWS payload is required.')

    def verify_key(self, op: KeyOperationType, k: JSONWebKey):
        if self.jwk_alg_claim == 'required' and k.alg is None:
            raise ValueError(f'The "alg" claim is required on a JSON Web Key.')
        match op:
            case 'sign' | 'verify':
                if k.alg is not None and k.alg not in self.allowed_signing_algorithms:
                    raise ValueError(f'JSONWebKey.alg is not permitted: {k.alg}')
            case _:
                raise NotImplementedError

    def verify_signatures(
        self,
        jws: 'MultiSignature',
        verified: tuple[tuple['Signature', JSONWebKey], ...]
    ) -> None:
        n = len(jws.signatures)
        v = len(verified)

        # Check if any key was used multiple times to create a
        # signature.
        seen: set[str] = set()
        for _, k in verified:
            if (t := k.thumbprint()) in seen:
                raise InvalidSignature(
                    'A key may not sign the same payload multiple times '
                    f'(thumbprint: {t[:6]})'
                )
            seen.add(t)

        match self.min_verified_signatures:
            case 'all':
                if v != n:
                    raise InvalidSignature('All signatures must be verified.')
            case 'required':
                if v < self.min_signatures:
                    raise InvalidSignature(f'At least {self.min_signatures} signature(s) must be verified.')