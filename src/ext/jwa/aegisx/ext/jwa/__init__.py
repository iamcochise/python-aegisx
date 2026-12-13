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
from cryptography.hazmat.primitives.hpke import AEAD
from cryptography.hazmat.primitives.hpke import KEM
from cryptography.hazmat.primitives.hpke import KDF

from .aes import AESWrappingAlgorithm
from .aes import AESEncryptionAlgorithm
from .bases import JSONWebAlgorithm
from .dilithium import MLDSA
from .ec import ES
from .ecdh import ECDH
from .ed import EdwardsCurveDSA
from .hmac import HS
from .hpke import HPKE
from .pbes import PBES
from .registry import compatible
from .registry import get
from .rsa import PS
from .rsa import RS
from .rsa import PKCS
from .rsa import OAEP
from .wrapping import AESKW


__all__: list[str] = [
    'compatible',
    'get',
    'JSONWebAlgorithm',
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
RS256           = RS('RS256', digestalg='sha256')
RS384           = RS('RS384', digestalg='sha384')
RS512           = RS('RS512', digestalg='sha512')
PS256           = PS('PS256', digestalg='sha256')
PS384           = PS('PS384', digestalg='sha384')
PS512           = PS('PS512', digestalg='sha512')
ES256           = ES('ES256', crv='P-256', digestalg='sha256')
ES384           = ES('ES384', crv='P-384', digestalg='sha384')
ES512           = ES('ES512', crv='P-521', digestalg='sha512')
BS256           = ES('BS256', crv='B-256', digestalg='sha256')
BS384           = ES('BS384', crv='B-384', digestalg='sha384')
BS512           = ES('BS512', crv='B-512', digestalg='sha512')
ES256K          = ES('ES256K', crv='P-256K', digestalg='sha256')
EdDSA           = EdwardsCurveDSA('EdDSA')
Ed448           = EdwardsCurveDSA('Ed448', crv='Ed448')
Ed25519         = EdwardsCurveDSA('Ed25519', crv='Ed25519')
Sr25519         = EdwardsCurveDSA('Sr25519', crv='Sr25519')
MLDSA44         = MLDSA('ML-DSA-44')
MLDSA65         = MLDSA('ML-DSA-65')
MLDSA87         = MLDSA('ML-DSA-87')

# Key wrapping algorithms
A128KW              = AESKW('A128KW', 16)
A192KW              = AESKW('A192KW', 24)
A256KW              = AESKW('A256KW', 32)
A128GCMKW           = AESWrappingAlgorithm('A128GCMKW', l=16)
A192GCMKW           = AESWrappingAlgorithm('A192GCMKW', l=24)
A256GCMKW           = AESWrappingAlgorithm('A256GCMKW', l=32)
RSA1_5              = PKCS('RSA1_5')
RSA_OAEP            = OAEP('RSA-OAEP', digestalg='sha1')
RSA_OAEP_256        = OAEP('RSA-OAEP-256', digestalg='sha256')
RSA_OAEP_384        = OAEP('RSA-OAEP-384', digestalg='sha384')
RSA_OAEP_512        = OAEP('RSA-OAEP-512', digestalg='sha512')
PBES2_HS256_A128KW  = PBES('PBES2-HS256+A128KW', 'sha256', 'A128KW')
PBES2_HS384_A192KW  = PBES('PBES2-HS384+A192KW', 'sha384', 'A192KW')
PBES2_HS512_A256KW  = PBES('PBES2-HS512+A256KW', 'sha512', 'A256KW')

# Key agreement algorithms
ECDH_ES              = ECDH('ECDH-ES')
ECDH_ES_A128KW       = ECDH('ECDH-ES+A128KW', wrap=A128KW)
ECDH_ES_A192KW       = ECDH('ECDH-ES+A192KW', wrap=A192KW)
ECDH_ES_A256KW       = ECDH('ECDH-ES+A256KW', wrap=A256KW)


# Content encryption algorithms
A128GCM         = AESEncryptionAlgorithm('A128GCM', l=16, mode='GCM')
A192GCM         = AESEncryptionAlgorithm('A192GCM', l=24, mode='GCM')
A256GCM         = AESEncryptionAlgorithm('A256GCM', l=32, mode='GCM')
A128CBC_HS256   = AESEncryptionAlgorithm('A128CBC-HS256', l=16, mode='CBC', digestmod='sha256')
A192CBC_HS384   = AESEncryptionAlgorithm('A192CBC-HS384', l=24, mode='CBC', digestmod='sha384')
A256CBC_HS512   = AESEncryptionAlgorithm('A256CBC-HS512', l=32, mode='CBC', digestmod='sha512')

# HPKE algorithms. HPKE-8, HPKE-9, HPKE-10, HPKE-12 and HPKE-13 are not included
# because cryptography does not support the aad parameter.
HPKE0       = HPKE('HPKE-0', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM, True)
HPKE1       = HPKE('HPKE-1', KEM.P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM, True)
HPKE2       = HPKE('HPKE-2', KEM.P521, KDF.HKDF_SHA512, AEAD.AES_256_GCM, True)
HPKE3       = HPKE('HPKE-3', KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM, True)
HPKE4       = HPKE('HPKE-4', KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305, True)
HPKE7       = HPKE('HPKE-7', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_256_GCM, True)
HPKE8       = HPKE('HPKE-8', ..., KDF.SHAKE256, AEAD.AES_256_GCM, True)
HPKE9       = HPKE('HPKE-9', KEM.MLKEM768_X25519, KDF.SHAKE256, AEAD.AES_256_GCM, True)
HPKE10      = HPKE('HPKE-10', KEM.MLKEM1024_P384, KDF.SHAKE256, AEAD.AES_256_GCM, True)
HPKE12      = HPKE('HPKE-12', KEM.MLKEM768, KDF.SHAKE256, AEAD.AES_256_GCM, True)
HPKE13      = HPKE('HPKE-13', KEM.MLKEM1024, KDF.SHAKE256, AEAD.AES_256_GCM, True)

# These are currently supported.
HPKE0_KE    = HPKE('HPKE-0-KE', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM, False)
HPKE1_KE    = HPKE('HPKE-1-KE', KEM.P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM, False)
HPKE2_KE    = HPKE('HPKE-2-KE', KEM.P521, KDF.HKDF_SHA512, AEAD.AES_256_GCM, False)
HPKE3_KE    = HPKE('HPKE-3-KE', KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM, False)
HPKE7_KE    = HPKE('HPKE-7-KE', KEM.P256, KDF.HKDF_SHA256, AEAD.AES_256_GCM, False)
HPKE8_KE    = HPKE('HPKE-8-KE', ..., KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE9_KE    = HPKE('HPKE-9-KE', KEM.MLKEM768_X25519, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE10_KE   = HPKE('HPKE-10-KE', KEM.MLKEM1024_P384, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE12_KE   = HPKE('HPKE-12-KE', KEM.MLKEM768, KDF.SHAKE256, AEAD.AES_256_GCM, False)
HPKE13_KE   = HPKE('HPKE-13-KE', KEM.MLKEM1024, KDF.SHAKE256, AEAD.AES_256_GCM, False)