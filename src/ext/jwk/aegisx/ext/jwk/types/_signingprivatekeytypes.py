from typing import Union

from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from aegisx.types import RistrettoPrivateKey
from aegisx.types import SymmetricSigningKey


__all__: list[str] = ['SigningPrivateKeyTypes']


SigningPrivateKeyTypes = Union[
    EllipticCurvePrivateKey,
    Ed448PrivateKey,
    Ed25519PrivateKey,
    RSAPrivateKey,
    RistrettoPrivateKey,
    SymmetricSigningKey,
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
]