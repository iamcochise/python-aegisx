"""
The :mod:`aegisx.ext.jwa` package specifies the algorithms that are used with
JSON Object Signing and Encryption (JOSE) as defined in :rfc:`7518`, :rfc:`8037`,
:rfc:`8410`, :rfc:`8812`, :rfc:`9864` and :rfc:`9964`. It also allows the registration of
custom algorithms for private deployments.

Available algorithms
====================
The :mod:`aegisx.ext.jwa` package exports the standardized algorithms listed
below:

+-----------------------+-----------+---------------------------------------------------+---------------------------+
| **Identifier**        | **Usage** | **Description**                                   | **Reference**             |
+=======================+===========+===================================================+===========================+
| ``HS256``             | Sign      | HMAC using SHA-256                                | :rfc:`7518`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``HS384``             | Sign      | HMAC using SHA-384                                | :rfc:`7518`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``HS512``             | Sign      | HMAC using SHA-512                                | :rfc:`7518`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``RS256``             | Sign      | RSA with PKCS #1 v1.5 padding and                 | :rfc:`7518`               |
|                       |           | SHA-256 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``RS384``             | Sign      | RSA with PKCS #1 v1.5 padding and                 | :rfc:`7518`               |
|                       |           | SHA-384 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``RS512``             | Sign      | RSA with PKCS #1 v1.5 padding and                 | :rfc:`7518`               |
|                       |           | SHA-512 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``PS256``             | Sign      | RSA with PSS padding and                          | :rfc:`7518`               |
|                       |           | SHA-256 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``PS384``             | Sign      | RSA with PSS padding and                          | :rfc:`7518`               |
|                       |           | SHA-384 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``PS512``             | Sign      | RSA with PSS padding and                          | :rfc:`7518`               |
|                       |           | SHA-512 hashing.                                  |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ES256``             | Sign      | Elliptic curve P-256 (``secp256r1prime256v1``)    | :rfc:`7518`               |
|                       |           | with SHA-256 hashing.                             |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ES384``             | Sign      | Elliptic curve P-384 (``secp384r1``)              | :rfc:`7518`               |
|                       |           | with SHA-384 hashing.                             |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ES512``             | Sign      | Elliptic curve P-521 (``secp521r1``)              | :rfc:`7518`               |
|                       |           | with SHA-512 hashing.                             |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ES256K``            | Sign      | Elliptic curve P-256K (``secp256k1``)             | :rfc:`8810`               |
|                       |           | with SHA-256 hashing.                             |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``EdDSA``             | Sign      | Edwards-curve DSA with Ed448 or Ed25519           | :rfc:`8037`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``Ed448``             | Sign      | Edwards-curve DSA with Ed448                      | :rfc:`9864`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``Ed25519``           | Sign      | Edwards-curve DSA with Ed25519                    | :rfc:`9864`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ML-DSA-44``         | Sign      | DSA with MLA-DSA-44                               | :rfc:`9964`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ML-DSA-65``         | Sign      | DSA with MLA-DSA-65                               | :rfc:`9964`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``ML-DSA-87``         | Sign      | DSA with MLA-DSA-87                               | :rfc:`9964`               |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| **Non-standard named algorithms**                                                                                 |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``BS256``             | Sign      | Elliptic curve ``brainpoolP256r1`` with SHA-256   |                           |
|                       |           | hashing.                                          |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``BS384``             | Sign      | Elliptic curve ``brainpoolP384r1`` with SHA-384   |                           |
|                       |           | hashing.                                          |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``BS512``             | Sign      | Elliptic curve ``brainpoolP512r1`` with SHA-512   |                           |
|                       |           | hashing.                                          |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+
| ``Sr25519``           | Sign      | Schnorr-signature with Curve25519-based           |                           |
|                       |           | with Ristretto255                                 |                           |
+-----------------------+-----------+---------------------------------------------------+---------------------------+

All algorithms listed in the above table are compatible with :mod:`aegisx.ext.jose`.

``JSONWebAlgorithm`` objects
============================
Each algorithm is implemented as a subclass of :class:`JSONWebAlgorithm`. An instance
represents a specific implementation of a certain cryptographic category. For example,
the RSA signing algorithms are implemented as the subclasses :class:`PS` and :class:`RS`,
representing PSS and PKCS #1 v1.5 signature algorithms respectively.
"""
from typing import overload
from typing import Literal

from cryptography.hazmat.primitives.hpke import AEAD
from cryptography.hazmat.primitives.hpke import KEM
from cryptography.hazmat.primitives.hpke import KDF

from .bases import ContentEncryptionAlgorithm
from .bases import DirectEncryption
from .bases import KeyAgreementAlgorithm
from .bases import KeyAgreementWithWrappingAlgorithm
from .bases import KeyEncryptionAlgorithm
from .bases import JSONWebAlgorithm
from ._dilithium import MLDSA
from ._ec import ES
from ._ec import ES as ECDSA
from ._ed import EdwardsCurveDSA
from ._hmac import HS
from ._hpke import HPKE
from ._pbes import PBES
from .registry import compatible
from .registry import get
from ._aescontentencryptionalgorithm import AESContentEncryptionAlgorithm
from ._aeskeyencryptionalgorithm import AESKeyEncryptionAlgorithm
from ._aeskeywrapalgorithm import AESKeyWrapAlgorithm
from ._rsaencryption import RSAKeyEncryptionAlgorithm
from ._rsasigning import PS
from ._rsasigning import RS


__all__: list[str] = [
    'compatible',
    'get',
    'AESContentEncryptionAlgorithm',
    'AESKeyEncryptionAlgorithm',
    'ContentEncryptionAlgorithm',
    'DirectEncryption',
    'JSONWebAlgorithm',
    'KeyEncryptionAlgorithm',
    'RSAKeyEncryptionAlgorithm',
    'ECDSA',
    'HS256',
    'HS384',
    'HS512',
    'RS256',
    'RS384',
    'RS512',
    'PS256',
    'PS384',
    'PS512',
    'ES256',
    'ES256K',
    'ES384',
    'ES512',
    'BS256',
    'BS384',
    'BS512',
    'EdDSA',
    'Ed448',
    'Ed25519',
    'Sr25519',
    'MLDSA44',
    'MLDSA65',
    'MLDSA87',
    'A128KW',
    'A192KW',
    'A256KW',
    'ECDH_ES',
    'ECDH_ES_A128KW',
    'ECDH_ES_A192KW',
    'ECDH_ES_A256KW',
    'A128GCMKW',
    'A192GCMKW',
    'A256GCMKW',
    'RSA1_5',
    'RSA_OAEP',
    'RSA_OAEP_256',
    'RSA_OAEP_384',
    'RSA_OAEP_512',
    'PBES2_HS256_A128KW',
    'PBES2_HS384_A192KW',
    'PBES2_HS512_A256KW',
    'A128GCM',
    'A192GCM',
    'A256GCM',
    'A128CBC_HS256',
    'A192CBC_HS384',
    'A256CBC_HS512',
]

#HS1             = HS('HS1', digestalg='sha1')
HS256           = HS('HS256', digestmod='sha256')
HS384           = HS('HS384', digestmod='sha384')
HS512           = HS('HS512', digestmod='sha512')
#RS1             = RS('RS1', digestalg='sha1')
RS256           = RS('RS256', digestmod='sha256', oid='1.2.840.113549.1.1.11')
RS384           = RS('RS384', digestmod='sha384', oid='1.2.840.113549.1.1.12')
RS512           = RS('RS512', digestmod='sha512', oid='1.2.840.113549.1.1.13')
PS256           = PS('PS256', digestmod='sha256')
PS384           = PS('PS384', digestmod='sha384')
PS512           = PS('PS512', digestmod='sha512')
ES256           = ES('ES256', crv='P-256', digestalg='sha256', oid='1.2.840.10045.4.3.2')
ES384           = ES('ES384', crv='P-384', digestalg='sha384', oid='1.2.840.10045.4.3.3')
ES512           = ES('ES512', crv='P-521', digestalg='sha512', oid='1.2.840.10045.4.3.4')
BS256           = ES('BS256', crv='B-256', digestalg='sha256', oid='1.2.840.10045.4.3.2')
BS384           = ES('BS384', crv='B-384', digestalg='sha384', oid='1.2.840.10045.4.3.3')
BS512           = ES('BS512', crv='B-512', digestalg='sha512', oid='1.2.840.10045.4.3.4')
ES256K          = ES('ES256K', crv='P-256K', digestalg='sha256', oid='1.2.840.10045.4.3.2')
EdDSA           = EdwardsCurveDSA('EdDSA')
Ed448           = EdwardsCurveDSA('Ed448', crv='Ed448', oid='1.3.101.113')
Ed25519         = EdwardsCurveDSA('Ed25519', crv='Ed25519', oid='1.3.101.112')
Sr25519         = EdwardsCurveDSA('Sr25519', crv='Sr25519')
MLDSA44         = MLDSA('ML-DSA-44', oid='2.16.840.1.101.3.4.3.17')
MLDSA65         = MLDSA('ML-DSA-65', oid='2.16.840.1.101.3.4.3.18')
MLDSA87         = MLDSA('ML-DSA-87', oid='2.16.840.1.101.3.4.3.19')

# Key wrapping algorithms
A128KW              = AESKeyWrapAlgorithm('A128KW', 16)
A192KW              = AESKeyWrapAlgorithm('A192KW', 24)
A256KW              = AESKeyWrapAlgorithm('A256KW', 32)
A128GCMKW           = AESKeyEncryptionAlgorithm('A128GCMKW', 'GCM', l=16, iv=96)
A192GCMKW           = AESKeyEncryptionAlgorithm('A192GCMKW', 'GCM', l=24, iv=96)
A256GCMKW           = AESKeyEncryptionAlgorithm('A256GCMKW', 'GCM', l=32, iv=96)
#RSA1_5              = PKCS('RSA1_5', digestalg='none', oid='1.2.840.113549.1.1.1')
RSA1_5              = RSAKeyEncryptionAlgorithm('RSA1_5', 'PKCSv1.5', 'none')
RSA_OAEP            = RSAKeyEncryptionAlgorithm('RSA-OAEP', 'OAEP', 'sha1')
RSA_OAEP_256        = RSAKeyEncryptionAlgorithm('RSA-OAEP-256', 'OAEP', 'sha256')
RSA_OAEP_384        = RSAKeyEncryptionAlgorithm('RSA-OAEP-384', 'OAEP', 'sha384')
RSA_OAEP_512        = RSAKeyEncryptionAlgorithm('RSA-OAEP-512', 'OAEP', 'sha512')
PBES2_HS256_A128KW  = PBES('PBES2-HS256+A128KW', 'sha256', 'A128KW')
PBES2_HS384_A192KW  = PBES('PBES2-HS384+A192KW', 'sha384', 'A192KW')
PBES2_HS512_A256KW  = PBES('PBES2-HS512+A256KW', 'sha512', 'A256KW')

# Key agreement algorithms
ECDH_ES              = KeyAgreementAlgorithm('ECDH-ES')
ECDH_ES_A128KW       = KeyAgreementWithWrappingAlgorithm('ECDH-ES+A128KW', wrap=A128KW)
ECDH_ES_A192KW       = KeyAgreementWithWrappingAlgorithm('ECDH-ES+A192KW', wrap=A192KW)
ECDH_ES_A256KW       = KeyAgreementWithWrappingAlgorithm('ECDH-ES+A256KW', wrap=A256KW)


# Content encryption algorithms
A128GCM         = AESContentEncryptionAlgorithm('A128GCM', 'GCM', 16, iv=12)
A192GCM         = AESContentEncryptionAlgorithm('A192GCM', 'GCM', 24, iv=12)
A256GCM         = AESContentEncryptionAlgorithm('A256GCM', 'GCM', 32, iv=12)
A128CBC_HS256   = AESContentEncryptionAlgorithm('A128CBC-HS256', 'CBC', 16, digestmod='sha256', iv=16)
A192CBC_HS384   = AESContentEncryptionAlgorithm('A192CBC-HS384', 'CBC', 24, digestmod='sha384', iv=16)
A256CBC_HS512   = AESContentEncryptionAlgorithm('A256CBC-HS512', 'CBC', 32, digestmod='sha512', iv=16)

# Direct encryption
DIR = DirectEncryption([A128GCM, A192GCM, A256GCM, A128CBC_HS256, A192CBC_HS384, A256CBC_HS512])


# Not supported by cryptography
#HPKE0       = HPKE('HPKE-0', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM, True)
#HPKE1       = HPKE('HPKE-1', KEM.P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM, True)
#HPKE2       = HPKE('HPKE-2', KEM.P521, KDF.HKDF_SHA512, AEAD.AES_256_GCM, True)
#HPKE3       = HPKE('HPKE-3', KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM, True)
#HPKE5       = HPKE('HPKE-5', ..., KDF.HKDF_SHA256, AEAD.AES_256_GCM, True)
#HPKE7       = HPKE('HPKE-7', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_256_GCM, True)
#HPKE8       = HPKE('HPKE-8', ..., KDF.SHAKE256, AEAD.AES_256_GCM, True)
#HPKE9       = HPKE('HPKE-9', KEM.MLKEM768_X25519, KDF.SHAKE256, AEAD.AES_256_GCM, True)
#HPKE10      = HPKE('HPKE-10', KEM.MLKEM1024_P384, KDF.SHAKE256, AEAD.AES_256_GCM, True)
#HPKE12      = HPKE('HPKE-12', KEM.MLKEM768, KDF.SHAKE256, AEAD.AES_256_GCM, True)
#HPKE13      = HPKE('HPKE-13', KEM.MLKEM1024, KDF.SHAKE256, AEAD.AES_256_GCM, True)

# These are currently supported.
HPKE0_KE    = HPKE('HPKE-0-KE', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM, False)
HPKE1_KE    = HPKE('HPKE-1-KE', KEM.P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM, False)
HPKE2_KE    = HPKE('HPKE-2-KE', KEM.P521, KDF.HKDF_SHA512, AEAD.AES_256_GCM, False)
HPKE3_KE    = HPKE('HPKE-3-KE', KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM, False)
#HPKE5_KE    = HPKE('HPKE-3-KE', ..., KDF.HKDF_SHA256, AEAD.AES_128_GCM, False)
HPKE7_KE    = HPKE('HPKE-7-KE', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_256_GCM, False)
#HPKE8_KE    = HPKE('HPKE-8-KE', ..., KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE9_KE    = HPKE('HPKE-9-KE', KEM.MLKEM768_X25519, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE10_KE   = HPKE('HPKE-10-KE', KEM.MLKEM1024_P384, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE12_KE   = HPKE('HPKE-12-KE', KEM.MLKEM768, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE13_KE   = HPKE('HPKE-13-KE', KEM.MLKEM1024, KDF.SHAKE256, AEAD.AES_256_GCM, False)


@overload
def get(
    name: Literal[
        'A128GCM',
        'A192',
        'A256GCM',
        'A128CBC-HS256',
        'A192CBC-HS384',
        'A256CBC-HS512',
    ]
) -> ContentEncryptionAlgorithm:
    ...


@overload
def get(
    name: Literal[
        'RSA1_5',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'RSA-OAEP-384',
        'RSA-OAEP-512',
        'A128KW',
        'A192KW',
        'A256GCMKW',
        'A128GCMKW',
        'A192GCMKW',
        'A256GCMKW',
        'PBES2-HS256+A128KW',
        'PBES2-HS384+A192KW',
        'PBES2-HS512+A256KW',
    ]
) -> KeyEncryptionAlgorithm:
    ...


@overload
def get(
    name: Literal['ECDH-ES']
) -> KeyAgreementAlgorithm:
    ...


@overload
def get(
    name: Literal['ECDH-ES+A128W', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW']
) -> KeyAgreementWithWrappingAlgorithm:
    ...


@overload
def get(
    name: Literal['dir']
) -> DirectEncryption:
    ...


@overload
def get(name: str) -> JSONWebAlgorithm: ...


def get(name: str) -> JSONWebAlgorithm | ContentEncryptionAlgorithm:
    return JSONWebAlgorithm.get(name)