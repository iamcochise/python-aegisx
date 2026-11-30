from typing import cast
from typing import Self

from pyasn1.codec.der import decoder
from pyasn1.codec.der import encoder


class DEREncoded:

    @classmethod
    def decode(cls, buf: bytes) -> Self:
        result, substrate = decoder.decode(buf, asn1Spec=cls()) # type: ignore
        if substrate:
            raise ValueError("DER-decoded caught unexpected input stream.")
        return cast(Self, result)

    def encode(self) -> bytes:
        return encoder.encode(self) # type: ignore