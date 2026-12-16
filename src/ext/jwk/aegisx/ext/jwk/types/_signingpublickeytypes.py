from typing import Union

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from aegisx.types import RistrettoPublicKey
from aegisx.types import SymmetricSigningKey


__all__: list[str] = ['SigningPublicKeyTypes']


SigningPublicKeyTypes = Union[
    EllipticCurvePublicKey,
    Ed448PublicKey,
    Ed25519PublicKey,
    RSAPublicKey,
    RistrettoPublicKey,
    SymmetricSigningKey,
    MLDSA44PublicKey,
    MLDSA65PublicKey,
    MLDSA87PublicKey,
]