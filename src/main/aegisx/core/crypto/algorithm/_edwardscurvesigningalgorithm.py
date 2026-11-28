import pydantic
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._signingalgorithm import SigningAlgorithm


class EdwardsCurveSigningAlgorithm(SigningAlgorithm):
    __supported_curves__ = {'Ed448', 'Ed25519', 'Sr25519'}
    __supported_key_types__ = {'OKP'}

    alg: str | None = pydantic.Field(
        default=None
    )

    def sign(
        self,
        key: Ed448PrivateKey | Ed25519PrivateKey,
        message: bytes,
        prehashed: bool = False
    ) -> bytes:
        return key.sign(message)

    def verify(
        self,
        key: Ed448PublicKey | Ed25519PublicKey,
        signature: bytes,
        message: bytes,
        prehashed: bool = False
    ) -> bool:
        try:
            key.verify(signature, message)
            return True
        except InvalidSignature:
            return False