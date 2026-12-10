import pytest

from aegisx.ext.jwk.models import JSONWebKeySet
from aegisx.ext import jwk


rsa2048 = jwk.rsa(2048)

TEST_KEYS = JSONWebKeySet(
    keys=[
        jwk.rsa(length=2048, kid='rsa-sign-2048', use='sig'),
        jwk.ec(crv='P-256', kid='ec-sign-es256', use='sig'),
        jwk.ec(crv='P-384', kid='ec-sign-es384', use='sig'),
        jwk.ec(crv='P-521', kid='ec-sign-es512', use='sig'),
        jwk.ec(crv='B-256', kid='ec-sign-bs256', use='sig'),
        jwk.ec(crv='B-384', kid='ec-sign-bs384', use='sig'),
        jwk.ec(crv='B-512', kid='ec-sign-bs512', use='sig'),
        jwk.ec(crv='Ed25519', kid='ed25519-sign', use='sig'),
        jwk.ec(crv='Ed448', kid='ed448-sign', use='sig'),
        jwk.ec(crv='Sr25519', kid='sr25519-sign', use='sig'),
        jwk.rsa(length=2048, kid='RSA-2048'),
        jwk.rsa(length=3072, kid='RSA-3072'),
        jwk.rsa(length=4096, kid='RSA-4096'),
        jwk.ec(crv='P-256', kid='P-256'),
        jwk.ec(crv='P-256K', kid='P-256K'),
        jwk.ec(crv='P-384', kid='P-384'),
        jwk.ec(crv='P-521', kid='P-521'),
        jwk.ec(crv='X448', kid='X448'),
        jwk.ec(crv='X25519', kid='X25519'),
        jwk.ec(crv='Ed448', kid='Ed448'),
        jwk.ec(crv='Ed25519', kid='Ed25519'),
        jwk.ec(crv='Sr25519', kid='Sr25519'),
        jwk.symmetric(32, 'sig', kid='HS-32'),
        jwk.symmetric(48, 'sig', kid='HS-48'),
        jwk.symmetric(64, 'sig', kid='HS-64'),
        jwk.symmetric(16, 'enc', kid='AES-128'),
        jwk.symmetric(24, 'enc', kid='AES-192'),
        jwk.symmetric(32, 'enc', kid='AES-256'),
        jwk.dilithium('ML-DSA-44', kid='mldsa44-sign'),
        jwk.dilithium('ML-DSA-65', kid='mldsa65-sign'),
        jwk.dilithium('ML-DSA-87', kid='mldsa87-sign'),
        # Signing keys with fixed algorithms.
        jwk.dilithium('ML-DSA-44', kid='ML-DSA-44'),
        jwk.dilithium('ML-DSA-65', kid='ML-DSA-65'),
        jwk.dilithium('ML-DSA-87', kid='ML-DSA-87'),
        jwk.rsa(length=2048, kid='RS256', alg='RS256'),
        jwk.rsa(length=2048, kid='RS384', alg='RS384'),
        jwk.rsa(length=2048, kid='RS512', alg='RS512'),
        jwk.rsa(length=2048, kid='PS256', alg='PS256'),
        jwk.rsa(length=2048, kid='PS384', alg='PS384'),
        jwk.rsa(length=2048, kid='PS512', alg='PS512'),
        jwk.ec('P-256', kid='ES256', alg='ES256'),
        jwk.ec('P-384', kid='ES384', alg='ES384'),
        jwk.ec('P-521', kid='ES512', alg='ES512'),
        jwk.ec('B-256', kid='BS256', alg='BS256'),
        jwk.ec('B-384', kid='BS384', alg='BS384'),
        jwk.ec('B-512', kid='BS512', alg='BS512'),
        jwk.ec('P-256K', kid='ES256K', alg='ES256K'),
        jwk.ec(crv='Ed25519', kid='Ed25519', alg='Ed25519'),
        jwk.ec(crv='Ed448', kid='Ed448', alg='Ed448'),
        jwk.ec(crv='Sr25519', kid='Sr25519', alg='Sr25519'),
        jwk.symmetric(32, use='sig', kid='HS256', alg='HS256'),
        jwk.symmetric(48, use='sig', kid='HS384', alg='HS384'),
        jwk.symmetric(64, use='sig', kid='HS512', alg='HS512'),
        # Key Encryption Keys (KEK).
        jwk.symmetric(16, use='enc', kid='A128KW', alg='A128KW'),
        jwk.symmetric(24, use='enc', kid='A192KW', alg='A192KW'),
        jwk.symmetric(32, use='enc', kid='A256KW', alg='A256KW'),
        jwk.symmetric(16, use='enc', kid='A128GCMKW', alg='A128GCMKW'),
        jwk.symmetric(24, use='enc', kid='A192GCMKW', alg='A192GCMKW'),
        jwk.symmetric(32, use='enc', kid='A256GCMKW', alg='A256GCMKW'),
        rsa2048.copy(kid='RSA1_5', alg='RSA1_5'),
        rsa2048.copy(kid='RSA-OAEP', alg='RSA-OAEP'),
        rsa2048.copy(kid='RSA-OAEP-256', alg='RSA-OAEP-256'),
        rsa2048.copy(kid='RSA-OAEP-384', alg='RSA-OAEP-384'),
        rsa2048.copy(kid='RSA-OAEP-512', alg='RSA-OAEP-512'),
        jwk.ec('P-256K', kid='ECDH-ES', alg='ECDH-ES'),
        jwk.ec('X448', kid='ECDH-ES+A128KW', alg='ECDH-ES+A128KW'),
        jwk.ec('X25519', kid='ECDH-ES+A192KW', alg='ECDH-ES+A192KW'),
        jwk.ec('P-256', kid='ECDH-ES+A256KW', alg='ECDH-ES+A256KW'),
        jwk.symmetric(16, use='enc', kid='PBES2-HS256+A128KW', alg='PBES2-HS256+A128KW'),
        jwk.symmetric(16, use='enc', kid='PBES2-HS384+A192KW', alg='PBES2-HS384+A192KW'),
        jwk.symmetric(16, use='enc', kid='PBES2-HS512+A256KW', alg='PBES2-HS512+A256KW'),
        jwk.symmetric(16, use='enc', kid='A128GCM', alg='A128GCM'),
        jwk.symmetric(24, use='enc', kid='A192GCM', alg='A192GCM'),
        jwk.symmetric(32, use='enc', kid='A256GCM', alg='A256GCM'),
    ])


@pytest.fixture
def jwks():
    return TEST_KEYS