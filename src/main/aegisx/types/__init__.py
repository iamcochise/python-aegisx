"""
===============================
``aegisx.types`` — Common types
===============================

Model field types
-----------------
.. autoclass:: CertificateURN
    :members:
    :exclude-members: __new__


.. autoclass:: X509Certificate
    :members:
    :exclude-members: __init__
"""
from ._certificateurn import CertificateURN
from ._digestalgorithm import DigestAlgorithm
from ._ellipticcurve import EllipticCurve
from ._encryptionresult import EncryptionResult
from ._generalname import parse_rfc5280_generalname
from ._generalname import GeneralNameAnnotation
from ._invalidcertificatechain import InvalidCertificateChain
from ._paddingalgorithm import PaddingAlgorithm
from ._plainbase64 import PlainBase64
from ._ristrettoprivatekey import RistrettoPrivateKey
from ._ristrettopublickey import RistrettoPublicKey
from ._spaceseparatedset import SpaceSeparatedSet
from ._symmetricencryptionkey import SymmetricEncryptionKey
from ._symmetricsigningkey import SymmetricSigningKey
from ._undecryptable import Undecryptable
from ._x500name import X500Name
from ._x509certificate import X509Certificate


__all__: list[str] = [
    'parse_rfc5280_generalname',
    'CertificateURN',
    'DigestAlgorithm',
    'EllipticCurve',
    'EncryptionResult',
    'GeneralNameAnnotation',
    'InvalidCertificateChain',
    'PaddingAlgorithm',
    'PlainBase64',
    'RistrettoPrivateKey',
    'RistrettoPublicKey',
    'SpaceSeparatedSet',
    'SymmetricEncryptionKey',
    'SymmetricSigningKey',
    'Undecryptable',
    'X500Name',
    'X509Certificate',
]