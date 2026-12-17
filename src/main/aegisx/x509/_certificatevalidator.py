from typing import Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

from aegisx.types import InvalidCertificateChain


class CertificateChainValidator:

    def verify_chain(
        self,
        certs: Sequence[x509.Certificate],
        public_key: PublicKeyTypes | None = None,
        require_key_cert_sign: bool = True
    ) -> None:
        """Validate that the given sequence of certificates forms a valid cryptographic chain.

        If :meth:`verify_chain` returns without raising an exception, the internal
        chain is valid. Each certificate in ``certs`` must be directly issued and signed
        by the next certificate in the sequence, with issuing certificates permitted to
        act as CAs (``BasicConstraints.ca`` and ``KeyUsage.key_cert_sign``) within any
        declared ``path_length`` constraint.

        To check if the chain starts with a certain public key, provide the `public_key` argument,
        which is any of :class:`cryptography.hazmat.primitives.asymmetric.types.PublicKeyTypes`.

        The `require_key_cert_sign` parameter specifies if a signing certificate must
        specify the `keyCertSign` flag through the key usage extension.

        .. warning::

            The :meth:`verify_chain` method only validates that the signatures form a
            chain and that issuing certificates are authorized to sign certificates.
            It does not verify trust anchors, extended key usage, validity periods, or
            certificate revocation lists.
        """
        if len(certs) < 2:
            raise InvalidCertificateChain(
                'invalid',
                'The certificate chain must contain at least 2 certificates.',
                certs=certs
            )
        if public_key is not None:
            leaf_der = certs[0].public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo
            )
            expected_der = public_key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if leaf_der != expected_der:
                raise InvalidCertificateChain(
                    'key_mismatch',
                    'Leaf certificate public key does not match the given key.',
                    certs=certs
                )

        pathlen = 0
        for i in range(len(certs) - 1):
            child = certs[i]
            issuer = certs[i + 1]
            if child == issuer:
                raise InvalidCertificateChain(
                    'invalid_duplicates',
                    'Certificate chain must not contain consecutive duplicate certificates.',
                    certs=certs
                )
            try:
                child.verify_directly_issued_by(issuer)
            except (InvalidSignature, UnsupportedAlgorithm, ValueError) as e:
                raise InvalidCertificateChain(
                    'invalid',
                    'Certificate signature verification failed in certificate chain.',
                    certs=certs
                ) from e

            # The basic constraints extension is required for issuers.
            try:
                bc = issuer.extensions.get_extension_for_class(x509.BasicConstraints)
            except x509.DuplicateExtension as e:
                raise InvalidCertificateChain(
                    'malformed_issuer',
                    'Issuing certificate is malformed (duplicate extension).',
                    certs=certs
                ) from e
            except x509.ExtensionNotFound as e:
                raise InvalidCertificateChain(
                    'invalid_issuer',
                    'Issuing certificate lacks BasicConstraints extension.',
                    certs=certs
                ) from e

            # The basic constraints must be critical.
            if not bc.critical:
                raise InvalidCertificateChain(
                    'invalid_basic_constraints',
                    'The basic constraints extension must be critical',
                    certs=certs
                )

            # The basic constraints must mark the certificate as a CA.
            if not bc.value.ca:
                raise InvalidCertificateChain(
                    'invalid_ca',
                    'Issuing certificate is not a CA.',
                    certs=certs
                )

            # The chain must respect any pathlen specification.
            if bc.value.path_length is not None and pathlen > bc.value.path_length:
                raise InvalidCertificateChain(
                    'length_exceeded',
                    'Certificate chain exceeds BasicConstraints path_length.',
                    certs=certs
                )

            if require_key_cert_sign:
                try:
                    key_usage = issuer.extensions.get_extension_for_class(x509.KeyUsage)
                except x509.DuplicateExtension as e:
                    raise InvalidCertificateChain(
                        'malformed_issuer',
                        'Issuing certificate is malformed (duplicate extension).',
                        certs=certs
                    ) from e
                except x509.ExtensionNotFound as e:
                    raise InvalidCertificateChain(
                        'key_usage_required',
                        'Issuing certificate lacks KeyUsage extension.',
                        certs=certs
                    ) from e

                if not key_usage.critical:
                    raise InvalidCertificateChain(
                        'key_usage_not_critical',
                        'The key usage extension must be critical',
                        certs=certs
                    )

                if not key_usage.value.key_cert_sign:
                    raise InvalidCertificateChain(
                        'key_usage_forbidden',
                        'Issuing certificate lacks keyCertSign KeyUsage.',
                        certs=certs
                    )

            if issuer.subject != issuer.issuer:
                pathlen += 1