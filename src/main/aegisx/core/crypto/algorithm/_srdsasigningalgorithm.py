from typing import Literal

import pydantic
from cryptography.exceptions import InvalidSignature

from aegisx.types import RistrettoPrivateKey
from aegisx.types import RistrettoPublicKey
from ._ellipticcurvealgorithm import EllipticCurveAlgorithm
from ._signingalgorithm import SigningAlgorithm


class SrDSASigningAlgorithm(SigningAlgorithm, EllipticCurveAlgorithm):
    __supported_curves__ = {'Sr25519'}

    alg: Literal['EdDSA'] = pydantic.Field(
        default=...
    )

    kty: Literal['OKP'] = pydantic.Field( # type: ignore
        default='OKP'
    )

    def generate(self) -> RistrettoPrivateKey:
        return RistrettoPrivateKey.generate()

    def sign(
        self,
        key: RistrettoPrivateKey,
        message: bytes,
        prehashed: bool = False
    ) -> bytes:
        assert not self.dig
        assert isinstance(key, RistrettoPrivateKey)
        return key.sign(message)

    def verify(
        self,
        key: RistrettoPublicKey,
        signature: bytes,
        message: bytes,
        prehashed: bool = False
    ) -> bool:
        assert not self.dig
        assert isinstance(key, RistrettoPublicKey)
        try:
            key.verify(
                signature=signature,
                data=message,
            )
            return True
        except InvalidSignature:
            return False