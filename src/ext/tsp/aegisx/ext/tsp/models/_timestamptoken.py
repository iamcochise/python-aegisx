from typing import Any
from typing import Self

from libcanonical.types import Base64
from libcanonical.types import NumericDate
from libcanonical.types import StandardBase64
from libcanonical.types import HTTPResourceLocator
from pyasn1.codec.der import encoder

from aegisx.bases import ASN1BaseModel
from aegisx.types import GeneralNameAnnotation
from aegisx.ext.tsp import types
from ._signerinfo import SignerInfo


class TimeStampToken(ASN1BaseModel):
    alg: types.DigestAlgorithmIdentifier
    dig: Base64
    url: HTTPResourceLocator
    iat: NumericDate
    iss: GeneralNameAnnotation
    sig: SignerInfo
    der: StandardBase64

    @classmethod
    def model_validate_asn(cls, obj: types.TimeStampToken, **extra: Any) -> Self:
        attrs: dict[str, Any] = {
            'alg': obj.tst_info.message_imprint.hash_algorithm.getComponentByName('algorithm'), # type: ignore
            'dig': Base64(bytes(obj.tst_info.message_imprint.hashed_message)),
            'iat': str(obj.tst_info.generated),
            'iss': obj.tst_info.tsa,
            'sig': SignerInfo.model_validate_asn(obj.content['signerInfos'][0]),
            'der': StandardBase64(encoder.encode(obj)), # type: ignore
            **extra
        }
        return cls.model_validate(attrs)