"""The :mod:`aegisx.x509.utils` package contains test utilities
for X.509 implementations.

.. warning::

    None of the functions in this package may be used in
    production environments.

The following functions and classes are exported:

``create_certificate()``
------------------------

.. autofunction:: create_certificate()
"""
import datetime
from typing import overload
from typing import Any
from typing import Literal

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from libcanonical.types import DomainName
from libcanonical.types import EmailAddress

from aegisx.bases import Algorithm
from aegisx.x509 import KeyUsageLiteral


@overload
def create_certificate(
    common_name: str,
    *,
    email: str | None = ...,
    k: CertificateIssuerPrivateKeyTypes | None = ...,
    ttl: int = ...,
    now: datetime.datetime | None = ...,
    issuer: x509.Certificate | None = ...,
    issuer_key: CertificateIssuerPrivateKeyTypes | None = ...,
    ca: bool = ...,
    pathlen: int | None = ...,
    force_basic_constraints: bool = ...,
    key_usage: set[KeyUsageLiteral] | None = ...,
    basic_constraints_critical: bool = ...,
    key_usage_critical: bool = ...,
    altnames: list[EmailAddress | DomainName] | None = ...,
    sign: bool | None = ...,
    signing_algorithm: Algorithm | None = ...,
    extensions: list[x509.ExtensionType] | None = ...
) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate]:
    ...


@overload
def create_certificate(
    common_name: str,
    *,
    email: str | None = ...,
    k: CertificateIssuerPrivateKeyTypes | None = ...,
    ttl: int = ...,
    now: datetime.datetime | None = ...,
    issuer: x509.Certificate | None = ...,
    issuer_key: CertificateIssuerPrivateKeyTypes | None = ...,
    ca: bool = ...,
    pathlen: int | None = ...,
    key_usage: set[KeyUsageLiteral] | None = ...,
    force_basic_constraints: bool = ...,
    basic_constraints_critical: bool = ...,
    key_usage_critical: bool = ...,
    altnames: list[EmailAddress | DomainName] | None = ...,
    sign: bool | None = ...,
    signing_algorithm: Algorithm | None = ...,
    extensions: list[x509.ExtensionType] | None = ...,
    encoding: Literal[None]
) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate]:
    ...


@overload
def create_certificate(
    common_name: str,
    *,
    email: str | None = ...,
    k: CertificateIssuerPrivateKeyTypes | None = ...,
    ttl: int = ...,
    now: datetime.datetime | None = ...,
    issuer: x509.Certificate | None = ...,
    issuer_key: CertificateIssuerPrivateKeyTypes | None = ...,
    ca: bool = ...,
    pathlen: int | None = ...,
    key_usage: set[KeyUsageLiteral] | None = ...,
    force_basic_constraints: bool = ...,
    basic_constraints_critical: bool = ...,
    key_usage_critical: bool = ...,
    altnames: list[EmailAddress | DomainName] | None = ...,
    sign: bool | None = ...,
    signing_algorithm: Algorithm | None = ...,
    extensions: list[x509.ExtensionType] | None = ...,
    encoding: Literal['PEM', 'DER']
) -> tuple[CertificateIssuerPrivateKeyTypes, bytes]:
    ...


def create_certificate(
    common_name: str,
    *,
    email: str | None = None,
    k: CertificateIssuerPrivateKeyTypes | None = None,
    ttl: int = 30,
    now: datetime.datetime | None = None,
    issuer: x509.Certificate | None = None,
    issuer_key: CertificateIssuerPrivateKeyTypes | None = None,
    ca: bool = False,
    pathlen: int | None = None,
    key_usage: set[KeyUsageLiteral] | None = None,
    force_basic_constraints: bool = False,
    altnames: list[EmailAddress | DomainName] | None = None,
    sign: bool | None = True,
    signing_algorithm: Algorithm | None = None,
    extensions: list[x509.ExtensionType] | None = None,
    basic_constraints_critical: bool = True,
    key_usage_critical: bool = True,
    encoding: Literal['DER', 'PEM'] | None = None,
) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate | bytes]:
    """Create a :class:`~cryptography.x509.Certificate` instance for testing purposes.
    Return a :class:`tuple` holding a private key and the certificate.

    The `common_name` argument is a string specicfying the ``CN`` name attribute on
    the certificates' subject. This argument is required. Further attributes for
    the certificate subject may specified with the following arguments:

    - `email`
    
    The signing key is specified using the `k` argument. If `k` is ``None``, then
    an elliptic curve private key is generated with the P-256 curve.

    The `ttl` argument sets the maximum lifetime for the certificate in seconds. Default is
    ``30``.

    The `now` argument specifies the current date and time. It defaults to the current
    system date and time.

    If the `ca` argument is ``True``, then the certificate may be used to certify other
    certificates.

    The `pathlen` argument specifies the maximum path length for a certificate chain.
    This argument is ignored if ``ca=False``.

    The `key_usage` argument is a set specfifying the allowed key usage with the
    X.509 KeyUsage extension.

    Use the `basic_constraints_critical` to mark the basic constraints as non-critical.
    Likewise, the `key_usage_critical` may be used to mark the key usage as non-critical.
    """
    key_usage = key_usage or set()
    if k is None:
        k = ec.generate_private_key(ec.SECP256R1())
    if sign and issuer is not None and issuer_key is None:
        raise ValueError('The `issuer_key` argument must be not None.')
    builder = x509.CertificateBuilder()\
        .serial_number(x509.random_serial_number())\
        .public_key(k.public_key())
    now = now or datetime.datetime.now(datetime.timezone.utc)
    exp = now + datetime.timedelta(seconds=ttl)
    builder = builder\
        .not_valid_before(now)\
        .not_valid_after(exp)\
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(k.public_key()),
            critical=False
        )

    # Construct the subject.
    attrs: list[x509.NameAttribute[Any]] = []
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    if email is not None:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))

    if ca or pathlen or force_basic_constraints:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=pathlen),
            critical=basic_constraints_critical
        )

    if key_usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature='digitalSignature' in key_usage,
                content_commitment='contentCommitment' in key_usage,
                key_encipherment='keyEncipherment' in key_usage,
                data_encipherment='dataEncipherment' in key_usage,
                key_agreement='keyAgreement' in key_usage,
                key_cert_sign='keyCertSign' in key_usage,
                crl_sign='crlSign' in key_usage,
                encipher_only='encipherOnly' in key_usage,
                decipher_only='decipherOnly' in key_usage,
            ),
            critical=key_usage_critical
        )

    # If there is no issuer, then the certificate is self-signed.
    builder = builder\
        .subject_name(x509.Name(attrs))\
        .issuer_name(issuer.subject if issuer else x509.Name(attrs)) # type: ignore

    for ext in (extensions or []):
        builder = builder.add_extension(ext, True)

    names: list[x509.GeneralName] = []
    for v in (altnames or []):
        if isinstance(v, EmailAddress):
            names.append(x509.RFC822Name(v))
        else:
            raise NotImplementedError

    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(names),
            critical=False
        )


    if signing_algorithm is not None:
        h = signing_algorithm.get_digest_algorithm()
    else:
        h = hashes.SHA256()
    crt = builder.sign(issuer_key or k, h)\
        if sign else builder.create_unsigned()
    match encoding:
        case 'DER':
            crt = crt.public_bytes(Encoding.DER)
        case 'PEM':
            crt = crt.public_bytes(Encoding.PEM)
        case None:
            pass

    return k, crt