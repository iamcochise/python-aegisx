from cryptography import x509

from aegisx.protocols import ISigner


class GoogleCertificateSigner(ISigner[NotImplemented, x509.Certificate, NotImplemented]):
    pass