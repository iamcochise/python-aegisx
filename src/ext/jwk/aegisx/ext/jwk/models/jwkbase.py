import hashlib
import json
from typing import Any
from typing import ClassVar
from typing import Generic
from typing import Literal
from typing import TypeVar

import pydantic
import pydantic_core
from cryptography.exceptions import InvalidSignature
from libcanonical.types import Base64
from libcanonical.types import HTTPSResourceLocator
from libcanonical.types import NumericDate
from libcanonical.utils.encoding import b64encode

from aegisx.bases import Algorithm
from aegisx.types import X509Certificate
from aegisx.types import InvalidCertificateChain
from aegisx.x509 import CertificateChainValidator
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwk.types import KeyOperationType
from aegisx.ext.jwk.types import KeyOperationSet
from aegisx.ext.jwk.types import KeyUseType
from aegisx.ext.jwk.types import ThumbprintHashAlgorithm


K = TypeVar('K')
O = TypeVar('O', bound=KeyOperationType)
U = TypeVar('U', bound=KeyUseType, default=Literal['sig', 'enc'])


class JWKBase(pydantic.BaseModel, Generic[K, O, U]):
    __thumbprint_claims__: ClassVar[list[str]]
    __algorithms__: ClassVar[list[str]]
    __public__: ClassVar[bool]

    kty: K = pydantic.Field(
        default=...,
        title="Key type",
        description=(
            "The `kty` (key type) parameter identifies the cryptographic algorithm "
            "family used with the key, such as `RSA` or `EC`.  `kty` values should "
            "either be registered in the IANA _JSON Web Key Types_ registry "
            "or be a value that contains a Collision-Resistant Name. The `kty` "
            "value is a case-sensitive string. This member MUST be present in "
            "a JWK."
        )
    )

    use: U | None = pydantic.Field(
        default=None,
        title="Use",
        description=(
            "The `use` (public key use) parameter identifies the intended use of "
            "the public key. The `use` parameter is employed to indicate whether "
            "a public key is used for encrypting data or verifying the signature "
            "on data."
        )
    )

    key_ops: KeyOperationSet = pydantic.Field(
        default_factory=KeyOperationSet,
        title="Key operations",
        description=(
            "The `key_ops` (key operations) parameter identifies the operation(s) "
            "for which the key is intended to be used. The `key_ops` parameter is "
            "intended for use cases in which public, private, or symmetric keys "
            "may be present."
        )
    )

    kid: str | None = pydantic.Field(
        default=None,
        title="Key ID",
        description=(
            "The `kid` (key ID) parameter is used to match a specific key.  "
            "This is used, for instance, to choose among a set of keys within "
            "a JWK Set during key rollover. The structure of the `kid` value "
            "is unspecified. When `kid` values are used within a JWK Set, "
            "different keys within the JWK Set SHOULD use distinct `kid` "
            "values. (One example in which different keys might use the same "
            "`kid` value is if they have different `kty` (key type) values "
            "but are considered to be equivalent alternatives by the "
            "application using them.) The `kid` value is a case-sensitive "
            "string.  Use of this member is OPTIONAL. When used with JWS "
            "or JWE, the `kid` value is used to match a JWS or JWE `kid` "
            "Header Parameter value."
        )
    )

    alg: JSONWebAlgorithm | None = pydantic.Field(
        default=None,
        title="Algorithm",
        description=(
            "The `alg` (algorithm) parameter identifies the algorithm intended "
            "for use with the key.  The values used should either be registered "
            "in the IANA JSON Web Signature and Encryption Algorithms_ registry "
            "or be a value that contains a Collision-Resistant Name.  The `alg` "
            "value is a case-sensitive ASCII string. Use of this member is "
            "OPTIONAL."
        )
    )

    x5u: HTTPSResourceLocator | None = pydantic.Field(
        default=None,
        title="X.509 URL",
        description=(
            "The `x5u` (X.509 URL) parameter is a URI [RFC3986] that refers to a "
            "resource for an X.509 public key certificate or certificate chain. "
            "The identified resource MUST provide a representation of the certificate "
            "or certificate chain that conforms to RFC 5280 in PEM-encoded form,"
            "with each certificate delimited as specified in Section 6.1 of RFC "
            "4945.  The key in the first certificate MUST match the public key "
            "represented by other members of the JWK. The protocol used to acquire "
            "the resource MUST provide integrity protection; an HTTP GET request "
            "to retrieve the certificate MUST use TLS as defined in RFC2818, RFC5246; "
            "the identity of the server MUST be validated, as per Section 6 of RFC "
            "6125.  Use of this member is OPTIONAL."
        )
    )

    x5c: list[X509Certificate] | None = pydantic.Field(
        default=None,
        title="X.509 Certificate Chain",
        min_length=1,
        description=(
            "The `x5c` (X.509 certificate chain) parameter contains a chain of "
            "one or more PKIX certificates (RFC5280).  The certificate chain "
            "is represented as a JSON array of certificate value strings. "
            "Each string in the array is a base64-encoded (Section 4 of [RFC4648] "
            "-- not base64url-encoded) DER (ITU.X690.1994) PKIX certificate "
            "value. The PKIX certificate containing the key value MUST be the "
            "first certificate. This MAY be followed by additional certificates, "
            "with each subsequent certificate being the one used to certify "
            "the previous one. The key in the first certificate MUST match "
            "the public key represented by other members of the JWK. "
            "Use of this member is OPTIONAL."
        )
    )

    x5t: Base64 | None = pydantic.Field(
        default=None,
        title="X.509 Certificate SHA-1 Thumbprint",
        description=(
            "The `x5t` (X.509 certificate SHA-1 thumbprint) parameter is a "
            "base64url-encoded SHA-1 thumbprint (a.k.a. digest) of the DER "
            "encoding of an X.509 certificate (RFC5280). Note that certificate "
            "thumbprints are also sometimes known as certificate fingerprints. "
            "The key in the certificate MUST match the public key represented "
            "by other members of the JWK.  Use of this member is OPTIONAL."
        ),
        min_length=20,
        max_length=20
    )

    x5t_s256: Base64 | None = pydantic.Field(
        default=None,
        title="X.509 Certificate SHA-256 Thumbprint",
        min_length=32,
        max_length=32,
        description=(
            "The `x5t#S256` (X.509 certificate SHA-256 thumbprint) parameter "
            "is a base64url-encoded SHA-256 thumbprint (a.k.a. digest) of the "
            "DER encoding of an X.509 certificate (RFC5280). Note that "
            "certificate thumbprints are also sometimes known as certificate "
            "fingerprints. The key in the certificate MUST match the public "
            "key represented by other members of the JWK.  Use of this member "
            "is OPTIONAL."
        ),
        alias='x5t#S256'
    )

    exp: NumericDate | None = pydantic.Field(
        default=None,
        title="Expires",
        description=(
            "The `exp` (expiration time) claim identifies the expiration "
            "time on or after which the JWK MUST NOT be accepted for "
            "processing. The processing of the `exp` claim requires "
            "that the current date/time MUST be before the expiration "
            "date/time listed in the `exp` claim. Implementers MAY "
            "provide for some small leeway, usually no more than a "
            "few minutes, to account for clock skew.  Its value MUST "
            "be a number containing a `NumericDate` value.  Use of this "
            "claim is OPTIONAL."
        )
    )

    nbf: NumericDate | None = pydantic.Field(
        default=None,
        title="Not before",
        description=(
            "The `nbf` (not before) claim identifies the time before which "
            "the JWT MUST NOT be accepted for processing.  The processing "
            "of the `nbf` claim requires that the current date/time MUST "
            "be after or equal to the not-before date/time listed in the "
            "`nbf` claim. Implementers MAY provide for some small leeway, "
            "usually no more than a few minutes, to account for clock skew. "
            "Its value MUST be a number containing a `NumericDate` value. "
            "Use of this claim is OPTIONAL."
        )
    )

    iat: NumericDate | None = pydantic.Field(
        default=None,
        title="Issued at",
        description=(
            "The `iat` (issued at) claim identifies the time at which "
            "the JWK was issued. This claim can be used to determine "
            "the age of the JWK. Its value MUST be a number containing "
            "a `NumericDate` value. Use of this claim is OPTIONAL."
        )
    )

    @property
    def private(self):
        return self.private_key()

    @property
    def public(self):
        return self.public_key()

    @pydantic.model_validator(mode='after')
    def _validate_use_matches_key_ops(self):
        if self.use is None or self.key_ops.use is None:
            return self
        if self.use not in {self.key_ops.use, None}:
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                "Key use '{use}' is incompatible with key operations {key_ops})}.",
                {'use': self.use, 'key_ops': self.key_ops.use}
            )
        return self # pragma: no cover

    @pydantic.model_validator(mode='after')
    def _validate_use_is_empty_on_derive(self):
        if (self.key_ops & {'deriveBits', 'deriveKey'}) and self.use:
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_forbidden_use',
                "The 'use' parameter must be empty when specifying deriveBits or deriveKey"
            )
        return self

    @pydantic.model_validator(mode='after')
    def _validate_x509(self):
        if not self.x5c:
            return self
        if self.is_symmetric():
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_integrity_error',
                'A symmetric key can not specify the "x5c" claim.'
            )
        crt, *chain = self.x5c
        if crt.public_key() != self.public_key():
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_x5c_public_key_mismatch',
                'The public key of the certificate presented in the "x5c" claim '
                'must match the public key of the JSON Web Key.',
            )
        if self.x5t and self.x5t != crt.thumbprint('sha1'):
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_x5c_thumbrint_mismatch',
                'The SHA-1 thumbprint of the certificate presented in the "x5c" claim '
                'must match the value of the "x5t" claim.',
            )
        if self.x5t_s256 and self.x5t_s256 != crt.thumbprint('sha256'):
            raise pydantic_core.PydanticCustomError(
                'jose_jwk_x5c_thumbrint_mismatch',
                'The SHA-1 thumbprint of the certificate presented in the "x5c" claim '
                'must match the value of the "x5t#S256" claim.',
            )
        if chain:
            validator = CertificateChainValidator()
            try:
                validator.verify_chain(
                    [crt.impl, *(x.impl for x in chain)],
                    require_key_cert_sign=True
                )
            except InvalidCertificateChain as e:
                assert e.reason != 'key_mismatch' # already checked in above steps
                match e.reason:
                    case 'invalid':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_invalid',
                            'The "x5c" claim did not hold a valid certificate chain.',
                        )
                    case 'invalid_duplicates':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_invalid_duplicates',
                            'The certificate chain in the "x5c" claim holds duplicates.',
                        )
                    case 'invalid_issuer':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_invalid_issuer',
                            'The "x5c" contains an non-issueing certificate.',
                        )
                    case 'key_usage_required':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_key_usage_required',
                            'The "x5c" contains an issueing certificate that '
                            'did not specify the X.509 KeyUsage extension.',
                        )
                    case 'key_usage_forbidden':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_key_usage_forbidden',
                            'The "x5c" contains an issueing certificate with '
                            'an X.509 KeyUsage extension that does not allow '
                            'certificate signing.',
                        )
                    case 'key_usage_not_critical':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_key_usage_not_critical',
                            'The "x5c" contains one or more certificates that did '
                            'not mark the key usage as critical.',
                        )
                    case 'length_exceeded':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_length_exceeded',
                            'The "x5c" contains one or more intermediate certificates '
                            'exceeding the maximum allowed path length.',
                        )
                    case 'invalid_ca':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_invalid_ca',
                            'The "x5c" contains one or more certificates that are '
                            'not a CA.',
                        )
                    case 'invalid_basic_constraints':
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_invalid_basic_constraints',
                            'The "x5c" contains one or more certificates that did '
                            'not mark the basis constraints as critical.',
                        )
                    case 'malformed_issuer': # pragma: no cover
                        # TODO: The cryptography package does not allow setting
                        # duplicate extensions so for now this is not tested.
                        raise pydantic_core.PydanticCustomError(
                            'jose_jwk_x5c_malformed_issuer',
                            'The "x5c" contains one or more malformed certificates.',
                        )
                    case _:
                        raise NotImplementedError

        return self

    def as_public(self) -> 'JWKBase[K, O, U]':
        raise NotImplementedError

    def is_private(self) -> bool:
        return not self.is_public()

    def is_public(self) -> bool:
        raise NotImplementedError

    def is_symmetric(self):
        return self.kty == 'oct'

    def length(self) -> int:
        raise NotImplementedError

    def pem(self) -> bytes:
        """Encode the key material to the PEM format and return a byte-sequence."""
        raise NotImplementedError

    def private_key(self) -> Any:
        raise NotImplementedError

    def public_key(self) -> Any:
        raise NotImplementedError

    def raw(self) -> bytes:
        raise NotImplementedError

    def sign(
        self,
        message: bytes,
        *,
        alg: Algorithm
    ) -> bytes:
        return alg.postprocess_signature(
            self.private.sign(alg.preprocess_payload(message), *alg)
        )

    def thumbprint(
        self,
        using: ThumbprintHashAlgorithm = 'sha256'
    ) -> str:
        """Compute the RFC 7638 JWK thumbprint using the given hash algorithm.

        :param using: Hash algorithm name (for example ``'sha256'``).
        :return: Base64url-encoded JWK thumbprint string.
        """
        claims = self.model_dump(
            mode='json',
            exclude_none=True,
            include=set(self.__thumbprint_claims__)
        )
        p = {name: claims[name] for name in sorted(self.__thumbprint_claims__)}
        c = json.dumps(p, separators=(',', ':'), sort_keys=True)
        h = hashlib.new(using)
        h.update(c.encode('utf-8'))
        return b64encode(h.digest(), encoder=str)

    def verify(
        self,
        signature: bytes,
        payload: bytes,
        alg: Algorithm
    ) -> bool:
        """Verifies that ``signature`` is valid for the given ``payload`` and
        this :class:`JSONWebKey`.
        """
        try:
            self.public.verify(signature, payload, *alg)
        except InvalidSignature:
            return False
        else:
            return True

    def __eq__(self, other: Any):
        if not isinstance(other, JWKBase):
            return NotImplemented
        return self.thumbprint('sha256') == other.thumbprint('sha256')

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(thumbprint={self.thumbprint()})"