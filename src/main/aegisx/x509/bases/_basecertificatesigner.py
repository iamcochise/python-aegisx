from typing import cast
from typing import Any
from typing import Generic
from typing import TypeVar

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyasn1.type import univ
from pyasn1.codec.der import decoder
from pyasn1.codec.der import encoder
from pyasn1_modules import rfc5280

from aegisx.bases import Algorithm
from aegisx.bases import Signer
from aegisx.protocols import ICryptoKey


K = TypeVar('K', default=ICryptoKey, bound=ICryptoKey)
A = TypeVar('A', default=Algorithm, bound=Algorithm)


class BaseCertificateSigner(
    Generic[K, A],
    Signer[K, x509.Certificate, A, rfc5280.Certificate, x509.Certificate]
):

    def postprocess_signature(
        self,
        message: x509.Certificate,
        signing_input: rfc5280.Certificate,
        signature: bytes,
        alg: A
    ) -> x509.Certificate:
        signing_input['signature'] = univ.BitString.fromOctetString(signature) # type: ignore
        return x509.load_der_x509_certificate(encoder.encode(signing_input)) # type: ignore

    def preprocess_signing_input(
        self,
        message: x509.Certificate,
        signing_input: rfc5280.Certificate,
        alg: A
    ) -> bytes:
        aid = alg.get_rfc5280_identifier()
        signing_input['tbsCertificate']['signature'] = aid
        signing_input['signatureAlgorithm'] = aid
        return cast(bytes, encoder.encode(signing_input['tbsCertificate'])) # type: ignore

    def signing_input(
        self,
        message: x509.Certificate,
        alg: A
    ) -> rfc5280.Certificate:
        crt, _ = cast(
                tuple[rfc5280.Certificate, Any],
            decoder.decode(
                message.public_bytes(serialization.Encoding.DER),
                asn1Spec=rfc5280.Certificate()
            )
        )
        assert not _
        return crt

    def sign_sync(
        self,
        message: x509.Certificate,
        signing_input: bytes,
        alg: A
    ) -> bytes:
        return super().sign_sync(message, signing_input, alg=alg)
