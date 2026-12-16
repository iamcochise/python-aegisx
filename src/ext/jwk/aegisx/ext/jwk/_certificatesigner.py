from cryptography import x509

from aegisx.x509 import BaseCertificateSigner
from aegisx.ext.jwa import JSONWebAlgorithm
from aegisx.ext.jwa import ECDSA
from .models import JSONWebKey


__all__: list[str] = ['CertificateSigner']


class CertificateSigner(BaseCertificateSigner[JSONWebKey, JSONWebAlgorithm]):
    """The :class:`~aegisx.ext.jwk.CertificateSigner` provides an interface
    to sign :class:`cryptography.x509.Certificate` objects using an asymmetric,
    private :class:`~aegisx.ext.jwk.models.JSONWebKey`.
    """

    def __init__(self, k: JSONWebKey):
        if k.is_symmetric(): # pragma: no cover
            raise ValueError('CertificateSigner requires an asymmetric key.')
        if not k.is_private(): # pragma: no cover
            raise ValueError('CertificateSigner requires a private key.')
        self.k = k

    def sign_sync(
        self,
        message: x509.Certificate,
        signing_input: bytes,
        alg: JSONWebAlgorithm
    ) -> bytes:
        signature = self.k.sign(signing_input, alg=alg)
        if isinstance(alg, ECDSA):
            # X.509 expects ASN.1 DER-signatures
            signature = alg.preprocess_signature(signature)
        return signature

    async def sign_async(
        self,
        message: x509.Certificate,
        signing_input: bytes,
        alg: JSONWebAlgorithm
    ) -> bytes:
        return self.sign_sync(message, signing_input, alg)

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