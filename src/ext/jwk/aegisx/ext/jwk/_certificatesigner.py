from cryptography import x509
from pyasn1_modules import rfc5280

from aegisx.x509.bases import BaseCertificateSigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa import ECDSA
from .models import JSONWebKey


__all__: list[str] = ['CertificateSigner']


class CertificateSigner(BaseCertificateSigner[JSONWebKey, JSONWebAlgorithm]):
    """The :class:`~aegisx.ext.jwk.CertificateSigner` provides an interface
    to sign :class:`cryptography.x509.Certificate` objects using an asymmetric,
    private :class:`~aegisx.ext.jwk.models.JSONWebKey`.
    """

    def postprocess_signature(
        self,
        message: x509.Certificate,
        signing_input: rfc5280.Certificate,
        signature: bytes,
        alg: JSONWebAlgorithm
    ) -> x509.Certificate:
        if isinstance(alg, ECDSA):
            # X.509 expects ASN.1 DER-signatures
            signature = alg.preprocess_signature(signature)
        return super().postprocess_signature(message, signing_input, signature, alg)

    def validate_algorithm(
        self,
        message: x509.Certificate,
        alg: JSONWebAlgorithm | None
    ) -> JSONWebAlgorithm:
        if not (alg := alg or self.k.alg):
            raise ValueError('The `alg` parameter can not be None.')
        if not alg.is_compatible(self.k):
            raise ValueError(
                f'Algorithm {alg} is not compatible with the configured key.'
            )
        return alg