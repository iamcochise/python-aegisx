import logging
from typing import Any
from typing import Self
from typing import cast

from pyasn1.codec.der import decoder
from pyasn1_modules import rfc2315
from pyasn1_modules import rfc2459
from pyasn1_modules import rfc2634
from pyasn1_modules import rfc5035
from libcanonical.types import Base64
from libcanonical.types import NumericDate

from aegisx.bases import ASN1BaseModel
from aegisx.types import CertificateURN
from aegisx.types import X500Name
from aegisx.ext.tsp.types import DigestAlgorithmIdentifier
from ._signature import Signature

logger = logging.getLogger(__name__)


class SignerInfo(ASN1BaseModel):
    alg: DigestAlgorithmIdentifier
    iss: X500Name
    ser: int
    iat: NumericDate | None
    crt: CertificateURN | None = None
    signature: Signature

    @classmethod
    def model_validate_asn(cls, obj: rfc2315.SignerInfo) -> Self:
        ias: rfc2315.IssuerAndSerialNumber = obj.getComponentByName('issuerAndSerialNumber') # type: ignore
        iss, ser = ( 
            cast(rfc2315.IssuerAndSerialNumber, ias.getComponentByName('issuer')), # type: ignore
            cast(rfc2459.CertificateSerialNumber, ias.getComponentByName('serialNumber')) # type: ignore
        )
        attrs: dict[str, Any] = {
            'alg': obj.getComponentByName('digestAlgorithm'), # type: ignore
            'iss': iss,
            'ser': int(ser),
            'iat': None,
            'signature': {
                'alg': str(obj['digestEncryptionAlgorithm'][0]), # type: ignore
                'dig': Base64(bytes(obj['encryptedDigest'])) # type: ignore
            },
            **cls.parse_attrs(obj['unauthenticatedAttributes']),
            **cls.parse_attrs(obj['authenticatedAttributes']),
        }
        return cls.model_validate(attrs)

    @classmethod
    def parse_attrs(cls, v: Any):
        attrs: dict[str, Any] = {}
        v = cast(list[rfc2315.Attribute], v)
        for attr in v:
            oid: str = str(attr['type']) # type: ignore
            match oid:
                case '1.2.840.113549.1.9.3': # Content type, not used
                    pass
                case '1.2.840.113549.1.9.4': # Message digest that was signed.
                    pass
                case '1.2.840.113549.1.9.5':
                    decoded, _ = cast(Any, decoder.decode(attr['values'][0])) # type: ignore
                    attrs['iat'] = str(decoded)
                case '1.2.840.113549.1.9.16.2.12': # Signing certificate v1 (SHA-1)
                    # Note that this is not a certificate, but a reference, also applies
                    # to v2.
                    decoded, _ = cast(
                        tuple[rfc2634.SigningCertificate, Any],
                        decoder.decode(attr['values'][0], rfc2634.SigningCertificate())
                    )
                    attrs['crt'] = CertificateURN('sha1', bytes(decoded['certs'][0]['certHash'])) # type: ignore
                case '1.2.840.113549.1.9.16.2.47': # Signing certificate v2.
                    decoded, _ = cast(
                        tuple[rfc5035.SigningCertificateV2, Any],
                        decoder.decode(attr['values'][0], rfc5035.SigningCertificateV2())
                    )
                    attrs['crt'] = CertificateURN.fromoid(
                        str(decoded['certs'][0]['hashAlgorithm']['algorithm']),  # type: ignore
                        bytes(decoded['certs'][0]['certHash']) # type: ignore
                    )
                case '1.2.840.113549.1.9.52': # Algorithm protection for substitution attacks.
                    # TODO
                    pass
                case _:
                    # Do nothing with unknown attributes (TODO)
                    logger.warning("Caught unknown OID while parsing SignerInfo: %s", oid)
        return attrs